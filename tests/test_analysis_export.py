import json

from pyhunter.analysis import global_score, kill_chain_coverage, narrative, profiles, score_alert
from pyhunter.cli import main
from pyhunter.export import build_containment
from pyhunter.models import Alert, niveau


def alerte(id="A-001", sev="haute", ip="203.0.113.5", kc="Exploitation", iocs=None, details=None):
    return Alert(id, "R", "Titre", sev, ["T1110"], kc, ip, 0, 60, 12, ["auth.log"],
                 iocs=iocs or [{"type": "ip", "value": ip}], details=details or {})


def test_seuils_alignes_sur_le_soar():
    assert (niveau(39), niveau(40), niveau(69), niveau(70)) == ("faible", "moyen", "moyen", "critique")


def test_score_explique_et_plafonne():
    a = alerte(sev="critique", iocs=[{"type": "ip", "value": "203.0.113.5",
                                      "enrichissement": {"verdict": "malveillant"}}],
               details={"succes_apres_echecs": [1]})
    score, why = score_alert(a)
    assert score == 90 and any("malveillant" in w for w in why) and why[-1].startswith("= 90")
    assert score_alert(alerte(sev="faible"))[0] == 20


def test_score_global_bonus_kill_chain():
    a, b = alerte("A-1", kc="Reconnaissance"), alerte("A-2", kc="Command & Control")
    a.score, b.score = 50, 60
    g = global_score([a, b])
    assert g["score"] == 63 and g["niveau"] == "moyen"
    assert global_score([])["score"] == 0


def test_kill_chain_profils_recit():
    a = alerte("A-1", kc="Reconnaissance")
    cov = {c["phase"]: c["couverte"] for c in kill_chain_coverage([a])}
    assert cov["Reconnaissance"] and not cov["Delivery"]
    a.score = 40
    assert profiles([a])[0]["role"] == "source externe hostile"
    assert "Phases de la Kill Chain" in narrative([a])[-1]


def test_confinement_ignore_ip_interne_propre_et_domaine_invalide():
    ok = alerte("A-1")
    propre = alerte("A-2", ip="198.51.100.9",
                    iocs=[{"type": "ip", "value": "198.51.100.9", "enrichissement": {"verdict": "propre"}}])
    interne = alerte("A-3", ip="192.168.1.5", kc="Command & Control",
                     iocs=[{"type": "domain", "value": "evil.test"}, {"type": "domain", "value": "x'; rm -rf /"}])
    c = build_containment([ok, propre, interne])
    assert list(c["ip_a_bloquer"]) == ["203.0.113.5"]
    assert list(c["hotes_a_isoler"]) == ["192.168.1.5"]
    assert list(c["domaines_a_bloquer"]) == ["evil.test"]


def test_cli_all_fail_on_et_rules(tmp_path, capsys):
    lab, out = tmp_path / "lab", tmp_path / "o"
    main(["lab", "--out", str(lab)])
    args = ["analyze", "--pcap", str(lab / "lab_attaque.pcap"), "--auth-log", str(lab / "auth.log"),
            "--evtx", str(lab / "security_events.xml"), "--annee", "2026", "--offline",
            "--cache", str(lab / "vt_cache_demo.json"), "--out", str(out), "--format", "all"]
    assert main(args + ["--fail-on", "critique"]) == 2
    assert main(args) == 0
    for f in ("rapport.html", "rapport.json", "blocklist.txt", "confinement.ps1", "confinement.sh", "alertes_soar.json"):
        assert (out / f).exists(), f
    rep = json.loads((out / "rapport.json").read_text(encoding="utf-8"))
    assert rep["score_global"]["score"] >= 70 and len(rep["kill_chain"]) == 7
    assert "-Apply" in (out / "confinement.ps1").read_text(encoding="utf-8-sig")
    assert len(json.loads((out / "alertes_soar.json").read_text(encoding="utf-8"))) == 5
    assert main(["analyze", "--pcap", "x", "--format", "pdf", "--out", str(out)]) == 1
    assert main(["rules"]) == 0 and "BF-001" in capsys.readouterr().out
