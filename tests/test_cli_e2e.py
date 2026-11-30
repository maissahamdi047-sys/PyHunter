import json

from pyhunter.cli import main


def test_scenario_complet(tmp_path):
    lab, out = tmp_path / "lab", tmp_path / "rapport"
    assert main(["lab", "--out", str(lab)]) == 0
    code = main(["analyze", "--pcap", str(lab / "lab_attaque.pcap"), "--auth-log", str(lab / "auth.log"),
                 "--evtx", str(lab / "security_events.xml"), "--annee", "2026", "--offline",
                 "--cache", str(lab / "vt_cache_demo.json"), "--out", str(out)])
    assert code == 0
    rep = json.loads((out / "rapport.json").read_text(encoding="utf-8"))
    assert [a["rule_id"] for a in rep["alertes"]] == ["PS-001", "BF-001", "BF-002", "DNS-001", "DNS-001"]
    assert rep["synthese"]["par_severite"]["critique"] == 2
    ids = {m["id"] for m in rep["mitre_attack"]}
    assert {"T1046", "T1110", "T1078", "T1071.004", "T1568.002", "T1048"} <= ids
    assert all(i["enrichissement"]["verdict"] in ("malveillant", "interne")
               for a in rep["alertes"] for i in a["iocs"])
    html = (out / "rapport.html").read_text(encoding="utf-8")
    assert "A-002" in html and "T1046" in html and "<script" not in html


def test_aucune_fausse_alerte_sur_trafic_normal(tmp_path):
    log = tmp_path / "auth.log"
    log.write_text("Nov 27 09:00:00 s sshd[1]: Failed password for bob from 192.168.1.5 port 1 ssh2\n" * 3,
                   encoding="utf-8")
    assert main(["analyze", "--auth-log", str(log), "--annee", "2026", "--offline",
                 "--cache", str(tmp_path / "c.json"), "--out", str(tmp_path / "o")]) == 0
    rep = json.loads((tmp_path / "o" / "rapport.json").read_text(encoding="utf-8"))
    assert rep["synthese"]["total_alertes"] == 0


def test_erreurs_utilisateur(tmp_path, capsys):
    assert main(["analyze", "--out", str(tmp_path)]) == 1
    assert main(["analyze", "--pcap", str(tmp_path / "absent.pcap"), "--out", str(tmp_path)]) == 1
    bad = tmp_path / "bad.yml"
    bad.write_text("- id: X\n", encoding="utf-8")
    assert main(["analyze", "--pcap", "x", "--rules", str(bad), "--out", str(tmp_path)]) == 1
    assert "champ obligatoire" in capsys.readouterr().err


def test_html_echappe_les_donnees_hostiles(tmp_path):
    log = tmp_path / "auth.log"
    lines = [f"Nov 27 09:00:{i:02d} s sshd[1]: Failed password for <script>alert(1)</script> from 5.6.7.8 port 1 ssh2"
             for i in range(12)]
    log.write_text("\n".join(lines) + "\n", encoding="utf-8")
    main(["analyze", "--auth-log", str(log), "--annee", "2026", "--offline",
          "--cache", str(tmp_path / "c.json"), "--out", str(tmp_path / "o")])
    assert "<script>alert" not in (tmp_path / "o" / "rapport.html").read_text(encoding="utf-8")
