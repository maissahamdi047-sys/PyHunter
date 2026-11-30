from pyhunter.ingest import read_auth_log, read_evtx, read_pcap
from pyhunter.labgen import generate


def test_auth_log_syslog_et_iso(tmp_path):
    p = tmp_path / "auth.log"
    p.write_text(
        "Nov 27 09:07:01 srv sshd[1]: Failed password for invalid user admin from 198.51.100.23 port 1 ssh2\n"
        "Nov 27 09:07:02 srv sshd[1]: Invalid user admin from 198.51.100.23 port 1\n"      # doublon ignoré
        "Nov 27 09:07:09 srv sshd[1]: Accepted password for admin from 198.51.100.23 port 2 ssh2\n"
        "2026-11-27T09:08:00.123456+00:00 srv sshd[2]: Failed password for root from 10.0.0.9 port 3 ssh2\n"
        "Nov 27 09:09:00 srv cron[9]: ignoré\n", encoding="utf-8")
    evs = list(read_auth_log(p, year=2026))
    assert [e.kind for e in evs] == ["auth_failure", "auth_success", "auth_failure"]
    assert evs[0].user == "admin" and evs[0].src_ip == "198.51.100.23" and evs[0].service == "ssh"
    assert abs((evs[2].ts - evs[1].ts) - 51.123456) < 1e-3


def test_evtx_xml(tmp_path):
    xml = ('<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4625</EventID>'
           '<TimeCreated SystemTime="2026-11-27T09:10:00.1234567Z"/></System><EventData>'
           '<Data Name="TargetUserName">Administrator</Data><Data Name="LogonType">10</Data>'
           '<Data Name="IpAddress">203.0.113.99</Data></EventData></Event>\n'
           '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4624</EventID>'
           '<TimeCreated SystemTime="2026-11-27T09:11:00Z"/></System><EventData>'
           '<Data Name="TargetUserName">x</Data><Data Name="LogonType">2</Data><Data Name="IpAddress">-</Data>'
           '</EventData></Event>')
    p = tmp_path / "sec.xml"
    p.write_text(xml, encoding="utf-8")
    evs = list(read_evtx(p))
    assert len(evs) == 1                      # la session locale (IP « - ») est ignorée
    assert evs[0].kind == "auth_failure" and evs[0].service == "rdp" and evs[0].user == "Administrator"


def test_pcap_syn_et_dns(tmp_path):
    generate(tmp_path)
    evs = list(read_pcap(tmp_path / "lab_attaque.pcap"))
    kinds = {e.kind for e in evs}
    assert kinds == {"tcp_syn", "dns_query"}
    assert any(e.src_ip == "203.0.113.45" and e.dst_port == 22 for e in evs)
    assert any(e.query.endswith(".dga-lab.test") for e in evs)


def test_fichier_absent(tmp_path):
    import pytest
    with pytest.raises(FileNotFoundError):
        list(read_auth_log(tmp_path / "x.log"))
