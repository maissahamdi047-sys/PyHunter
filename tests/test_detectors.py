from pathlib import Path

from pyhunter.detectors import run_detection
from pyhunter.detectors.engine import shannon, split_domain
from pyhunter.models import Event
from pyhunter.rules import load_rules

RULES = load_rules(Path(__file__).resolve().parent.parent / "rules" / "default_rules.yml")


def syn(ts, port, src="1.2.3.4", dst="10.0.0.5"):
    return Event(ts, "pcap", "tcp_syn", src, dst, port, "tcp", raw=f"SYN {port}")


def fail(ts, ip="5.6.7.8", user="root", source="auth.log", service="ssh"):
    return Event(ts, source, "auth_failure", ip, "", 22, service, user=user, raw=f"fail {user}")


def dns(ts, name, src="192.168.1.5"):
    return Event(ts, "pcap", "dns_query", src, "192.168.1.1", 53, "dns", query=name, raw=name)


def test_entropie():
    assert shannon("aaaa") == 0
    assert shannon("abcd") == 2.0
    assert shannon("x7f3k9q2m1a8b4c") > 3.5
    assert shannon("mail") < 2.5


def test_split_domain():
    assert split_domain("a.b.evil.com") == ("a.b", "evil.com")
    assert split_domain("www.site.com.tn") == ("www", "site.com.tn")
    assert split_domain("localhost") == ("", "localhost")


# ---- scan de ports
def test_scan_detecte_et_fusionne_en_une_alerte():
    evs = [syn(i * 0.1, p) for i, p in enumerate(range(1, 61))]   # 60 ports en 6 s
    al = [a for a in run_detection(evs, RULES) if a.rule_id == "PS-001"]
    assert len(al) == 1 and al[0].details["ports_distincts"] == 60 and "T1046" in al[0].attack


def test_scan_sous_le_seuil_ou_trop_lent():
    assert not run_detection([syn(i, p) for i, p in enumerate(range(1, 14))], RULES)       # 13 < 15
    assert not run_detection([syn(i * 10, p) for i, p in enumerate(range(1, 40))], RULES)  # 1 port/10 s
    assert not run_detection([syn(i * 0.1, 80) for i in range(200)], RULES)                # même port répété


# ---- brute force
def test_bruteforce_seuil_exact_et_fenetre():
    assert len(run_detection([fail(i) for i in range(10)], RULES)) == 1          # 10 en 9 s
    assert not run_detection([fail(i) for i in range(9)], RULES)                  # 9 < 10
    assert not run_detection([fail(i * 7) for i in range(10)], RULES)             # 10 en 63 s > 60 s


def test_bruteforce_isole_par_ip():
    evs = [fail(i, ip=f"9.9.9.{i % 5}") for i in range(20)]                       # 4 essais par IP
    assert not run_detection(evs, RULES)


def test_succes_apres_echecs_passe_en_critique():
    evs = [fail(i) for i in range(12)]
    evs.append(Event(30, "auth.log", "auth_success", "5.6.7.8", "", 22, "ssh", user="root", raw="ok"))
    a = run_detection(evs, RULES)[0]
    assert a.severite == "critique" and "T1078" in a.attack and "succes_apres_echecs" in a.details


def test_password_spraying():
    evs = [fail(i, user=f"user{i}") for i in range(12)]
    a = run_detection(evs, RULES)[0]
    assert "T1110.003" in a.attack and "spraying" in a.details["profil"]


def test_rdp_via_evtx():
    evs = [fail(i, source="evtx", service="rdp") for i in range(12)]
    a = run_detection(evs, RULES)
    assert [x.rule_id for x in a] == ["BF-002"]


# ---- DNS
def test_dns_dga_detecte():
    evs = [dns(i * 5, f"{'x7f3k9q2m1a8b4c'[i % 5:]}{i}z9q2w8e7r6.evil.test") for i in range(6)]
    a = run_detection(evs, RULES)
    assert a and a[0].rule_id == "DNS-001" and a[0].details["domaine"] == "evil.test"


def test_dns_legitime_et_liste_blanche_ignores():
    evs = [dns(i, n) for i, n in enumerate(["www.google.com", "mail.microsoft.com", "github.com"] * 4)]
    evs += [dns(20 + i, f"a1b2c3d4e5f6{i}g7h8.akamaiedge.net") for i in range(6)]   # liste blanche
    assert not run_detection(evs, RULES)


def test_dns_trop_peu_de_requetes():
    assert not run_detection([dns(i, f"x7f3k9q2m1a8b4c{i}z.evil.test") for i in range(2)], RULES)


def test_dns_tunnel():
    evs = [dns(i * 2, "mfrggzdfmztwq2lknnwg23tpobyxe43uovwgy3bamjqxgzjaonqxizlsmvzw63q%d.t.test" % i)
           for i in range(5)]
    a = run_detection(evs, RULES)[0]
    assert "T1048" in a.attack and "tunnel" in a.details["profil"]


def test_ids_sequentiels_et_ordre_chronologique():
    evs = [fail(500 + i) for i in range(12)] + [syn(i * 0.1, p) for i, p in enumerate(range(1, 40))]
    al = run_detection(evs, RULES)
    assert [a.id for a in al] == ["A-001", "A-002"] and al[0].rule_id == "PS-001"
