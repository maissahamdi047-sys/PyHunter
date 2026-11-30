"""Enrichissement des IOC via l'API VirusTotal v3, avec cache local et mode hors ligne.

La clé API n'est JAMAIS écrite dans le code : variable d'environnement VT_API_KEY
(ou option --vt-key). Sans clé, ou avec --offline, seul le cache local est utilisé.
"""
from __future__ import annotations

import ipaddress
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Callable

from .models import Alert

VT_URL = {"ip": "https://www.virustotal.com/api/v3/ip_addresses/{}",
          "domain": "https://www.virustotal.com/api/v3/domains/{}"}
_INTERNES = [ipaddress.ip_network(n) for n in
             ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8",
              "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10")]


def est_interne(value: str) -> bool:
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    return any(ip in n for n in _INTERNES)


def verdict(stats: dict) -> str:
    mal, susp = stats.get("malicious", 0), stats.get("suspicious", 0)
    if mal >= 3:
        return "malveillant"
    if mal >= 1 or susp >= 2:
        return "suspect"
    return "propre" if sum(stats.values()) else "inconnu"


class Cache:
    def __init__(self, path: str | Path | None, ttl: int = 86400):
        self.path, self.ttl = (Path(path) if path else None), ttl
        self.data: dict = {}
        if self.path and self.path.exists():
            try:
                self.data = json.loads(self.path.read_text(encoding="utf-8"))
            except (json.JSONDecodeError, OSError):
                self.data = {}

    @staticmethod
    def key(t: str, v: str) -> str:
        return f"{t}:{v.lower()}"

    def get(self, t: str, v: str, allow_stale: bool = False):
        e = self.data.get(self.key(t, v))
        if not e:
            return None
        if allow_stale or e.get("permanent") or time.time() - e.get("cached_at", 0) < self.ttl:
            return e
        return None

    def put(self, t: str, v: str, entry: dict) -> None:
        entry["cached_at"] = time.time()
        self.data[self.key(t, v)] = entry
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.data, indent=2, ensure_ascii=False), encoding="utf-8")


def vt_fetch(ioc_type: str, value: str, api_key: str, timeout: int = 15) -> dict:
    req = urllib.request.Request(VT_URL[ioc_type].format(value), headers={"x-apikey": api_key})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        attrs = json.load(resp)["data"]["attributes"]
    stats = attrs.get("last_analysis_stats", {})
    return {"verdict": verdict(stats), "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0), "harmless": stats.get("harmless", 0),
            "reputation": attrs.get("reputation", 0), "pays": attrs.get("country", ""),
            "proprietaire": attrs.get("as_owner", ""), "source": "virustotal"}


def enrich_alerts(alerts: list[Alert], cache_path: str | None = None, offline: bool = False,
                  api_key: str | None = None, fetcher: Callable | None = None,
                  delai: float = 15.0, log: Callable[[str], None] = lambda m: None) -> dict:
    """Ajoute à chaque IOC un champ 'enrichissement'. Retourne des statistiques."""
    api_key = api_key or os.environ.get("VT_API_KEY")
    cache = Cache(cache_path)
    fetcher = fetcher or vt_fetch
    online = bool(api_key) and not offline
    stats = {"mode": "en ligne" if online else "hors ligne", "cache": 0, "api": 0, "erreurs": 0}
    if not online:
        log("[enrich] mode hors ligne : cache local uniquement"
            + ("" if offline else " (aucune clé VT_API_KEY)"))
    last_call = 0.0
    seen: dict[tuple[str, str], dict] = {}
    for alert in alerts:
        for ioc in alert.iocs:
            t, v = ioc["type"], ioc["value"]
            if (t, v) in seen:
                ioc["enrichissement"] = seen[(t, v)]
                continue
            if t == "ip" and est_interne(v):
                res = {"verdict": "interne", "source": "aucune (adresse privée, non envoyée à VT)"}
            elif (hit := cache.get(t, v, allow_stale=not online)):
                res = {k: x for k, x in hit.items() if k != "cached_at"}
                res["source"] = (res.get("source", "") + " (cache)").strip()
                stats["cache"] += 1
            elif online:
                wait = delai - (time.time() - last_call)
                if last_call and wait > 0:
                    time.sleep(wait)          # quota API gratuit : 4 requêtes/minute
                try:
                    res = fetcher(t, v, api_key)
                    cache.put(t, v, dict(res))
                    stats["api"] += 1
                except urllib.error.HTTPError as exc:
                    if exc.code == 404:       # IOC jamais vu par VirusTotal : ce n'est pas une panne
                        res = {"verdict": "inconnu", "source": "virustotal (IOC absent de la base)"}
                        cache.put(t, v, dict(res))
                        stats["api"] += 1
                    else:                     # 401 clé invalide, 429 quota dépassé...
                        res = {"verdict": "indisponible", "source": f"erreur API HTTP {exc.code}"}
                        stats["erreurs"] += 1
                except (urllib.error.URLError, OSError, KeyError, ValueError) as exc:
                    res = {"verdict": "indisponible", "source": f"erreur API : {exc}"}
                    stats["erreurs"] += 1
                last_call = time.time()
            else:
                res = {"verdict": "non enrichi", "source": "hors ligne, absent du cache"}
            seen[(t, v)] = res
            ioc["enrichissement"] = res
    return stats
