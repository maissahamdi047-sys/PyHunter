import pytest
from pathlib import Path

from pyhunter.rules import RuleError, load_rules, parse_duration

DEFAUT = Path(__file__).resolve().parent.parent / "rules" / "default_rules.yml"


def test_regles_par_defaut_valides():
    rules = load_rules(DEFAUT)
    assert {r.id for r in rules} == {"PS-001", "BF-001", "BF-002", "DNS-001"}
    bf = next(r for r in rules if r.id == "BF-001")
    assert (bf.seuil, bf.fenetre, bf.severite, bf.attack) == (10, 60, "haute", ["T1110"])
    assert bf.atteint(10) and not bf.atteint(9)


@pytest.mark.parametrize("val,sec", [("60s", 60), ("5m", 300), ("1h", 3600), (45, 45)])
def test_duree(val, sec):
    assert parse_duration(val) == sec


def test_duree_invalide():
    with pytest.raises(RuleError):
        parse_duration("abc")


def _ecrire(tmp_path, contenu):
    p = tmp_path / "r.yml"
    p.write_text(contenu, encoding="utf-8")
    return p


def test_champ_manquant(tmp_path):
    with pytest.raises(RuleError, match="champ obligatoire"):
        load_rules(_ecrire(tmp_path, "- id: X\n  titre: t\n"))


def test_metrique_inconnue(tmp_path):
    y = "- {id: X, titre: t, source: pcap, condition: 'foo >= 3', fenetre: 5s, severite: haute, attack: T1}"
    with pytest.raises(RuleError, match="métrique inconnue"):
        load_rules(_ecrire(tmp_path, y))


def test_severite_invalide(tmp_path):
    y = "- {id: X, titre: t, source: pcap, condition: 'ports_distincts >= 3', fenetre: 5s, severite: grave, attack: T1}"
    with pytest.raises(RuleError, match="sévérité"):
        load_rules(_ecrire(tmp_path, y))


def test_yaml_casse_et_fichier_absent(tmp_path):
    with pytest.raises(RuleError):
        load_rules(_ecrire(tmp_path, "- id: [oups"))
    with pytest.raises(RuleError, match="introuvable"):
        load_rules(tmp_path / "nope.yml")


def test_doublons(tmp_path):
    r = "- {id: X, titre: t, source: pcap, condition: 'ports_distincts >= 3', fenetre: 5s, severite: haute, attack: T1}\n"
    with pytest.raises(RuleError, match="double"):
        load_rules(_ecrire(tmp_path, r + r))
