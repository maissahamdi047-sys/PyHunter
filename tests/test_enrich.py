import json
import urllib.error

from pyhunter.enrich import enrich_alerts, est_interne, verdict
from pyhunter.models import Alert


def alerte(*iocs):
    return Alert("A-001", "R", "t", "haute", ["T1110"], "", "1.1.1.1", 0, 1, 1, ["pcap"],
                 iocs=[{"type": t, "value": v} for t, v in iocs])


def test_verdict_et_ip_interne():
    assert verdict({"malicious": 5}) == "malveillant"
    assert verdict({"malicious": 1}) == "suspect"
    assert verdict({"harmless": 60}) == "propre"
    assert verdict({}) == "inconnu"
    assert est_interne("192.168.1.5") and est_interne("10.1.2.3") and not est_interne("203.0.113.5")


def test_api_puis_cache(tmp_path):
    appels = []

    def faux(t, v, key):
        appels.append(v)
        return {"verdict": "malveillant", "malicious": 9, "source": "virustotal"}

    cache = str(tmp_path / "c.json")
    a = alerte(("ip", "203.0.113.5"))
    s = enrich_alerts([a], cache_path=cache, api_key="K", fetcher=faux, delai=0)
    assert s["api"] == 1 and a.iocs[0]["enrichissement"]["verdict"] == "malveillant"
    b = alerte(("ip", "203.0.113.5"))
    s2 = enrich_alerts([b], cache_path=cache, api_key="K", fetcher=faux, delai=0)
    assert s2["cache"] == 1 and s2["api"] == 0 and appels == ["203.0.113.5"]
    assert "(cache)" in b.iocs[0]["enrichissement"]["source"]


def test_hors_ligne_ne_fait_aucun_appel(tmp_path):
    def interdit(*a):
        raise AssertionError("appel réseau en mode hors ligne")

    a = alerte(("ip", "203.0.113.5"))
    s = enrich_alerts([a], cache_path=str(tmp_path / "c.json"), offline=True, api_key="K", fetcher=interdit)
    assert s["mode"] == "hors ligne" and a.iocs[0]["enrichissement"]["verdict"] == "non enrichi"


def test_hors_ligne_lit_le_cache_meme_perime(tmp_path):
    c = tmp_path / "c.json"
    c.write_text(json.dumps({"ip:203.0.113.5": {"verdict": "malveillant", "cached_at": 1}}), encoding="utf-8")
    a = alerte(("ip", "203.0.113.5"))
    enrich_alerts([a], cache_path=str(c), offline=True)
    assert a.iocs[0]["enrichissement"]["verdict"] == "malveillant"


def test_ip_privee_jamais_envoyee(tmp_path):
    def interdit(*a):
        raise AssertionError("IP privée envoyée à l'API")

    a = alerte(("ip", "192.168.56.20"))
    enrich_alerts([a], cache_path=str(tmp_path / "c.json"), api_key="K", fetcher=interdit, delai=0)
    assert a.iocs[0]["enrichissement"]["verdict"] == "interne"


def test_api_indisponible_degradation_propre(tmp_path):
    def panne(*a):
        raise urllib.error.URLError("timeout")

    a = alerte(("domain", "evil.test"))
    s = enrich_alerts([a], cache_path=str(tmp_path / "c.json"), api_key="K", fetcher=panne, delai=0)
    assert s["erreurs"] == 1 and a.iocs[0]["enrichissement"]["verdict"] == "indisponible"


def test_http_404_inconnu_et_401_indisponible(tmp_path):
    def f404(*a):
        raise urllib.error.HTTPError("u", 404, "nf", {}, None)

    def f401(*a):
        raise urllib.error.HTTPError("u", 401, "bad key", {}, None)

    a = alerte(("ip", "203.0.113.7"))
    enrich_alerts([a], cache_path=str(tmp_path / "c.json"), api_key="K", fetcher=f404, delai=0)
    assert a.iocs[0]["enrichissement"]["verdict"] == "inconnu"
    b = alerte(("ip", "203.0.113.8"))
    s = enrich_alerts([b], cache_path=str(tmp_path / "c2.json"), api_key="K", fetcher=f401, delai=0)
    assert b.iocs[0]["enrichissement"]["verdict"] == "indisponible" and s["erreurs"] == 1
