# Rôle : Développeur Python. Épreuves qui ne demandent aucune base : analyse du journal, règles, contrat OpenAPI, classement.
import json
from pathlib import Path

from sonde.sonde_sshd import analyser

RACINE = Path(__file__).resolve().parents[1]


def _entree(msg, t=1766224800_000000):
    return json.dumps({"MESSAGE": msg, "__REALTIME_TIMESTAMP": str(t)})


def test_analyse_du_journal_sshd():
    lignes = [
        _entree("Accepted publickey for root from 203.0.113.10 port 51000 ssh2: ED25519 SHA256:DemoCleAlpha"),
        _entree("Accepted publickey for root from 203.0.113.10 port 51001 ssh2: ED25519 SHA256:DemoCleAlpha", 1766224900_000000),
        _entree("Invalid user admin from 198.51.100.200 port 4444"),
        _entree("Failed password for invalid user admin from 198.51.100.200 port 4445 ssh2"),
        _entree("Connection closed by authenticating user root 198.51.100.201 port 22 [preauth]"),
        "ligne illisible",
    ]
    connexions, echecs = analyser(lignes)
    assert list(connexions) == [("SHA256:DemoCleAlpha", "203.0.113.10", "root", "ssh-ed25519")]
    assert list(connexions.values())[0].startswith("2025-12-20T10:01:40")
    assert echecs == {"198.51.100.200": 2, "198.51.100.201": 1}


def test_les_regles_python_sont_celles_du_fichier_cypher():
    from app import regles

    texte = (RACINE / "cypher" / "02_regles.cypher").read_text(encoding="utf-8")
    for r in (regles.REGLE_1_IP_INCONNUE, regles.REGLE_2_ZERO_TRUST, regles.REGLE_3_ROBOT):
        assert r.splitlines()[0] in texte and r.lstrip().startswith("MATCH") and "$" in r


def test_aucune_regle_ne_concatene_une_valeur_de_sonde():
    from app import regles

    for r in (regles.REGLE_1_IP_INCONNUE, regles.REGLE_3_ROBOT):
        assert "$adresse" in r          # paramètres, jamais de f-string


def test_contrat_openapi_versionne():
    from app.main import app

    attendu = json.loads((RACINE / "openapi.json").read_text(encoding="utf-8"))
    assert app.openapi() == attendu, "contrat changé : régénérer openapi.json (README §4)"


def test_classement_reseau(tmp_path):
    from app.reseaux import classer

    f = tmp_path / "r.json"
    f.write_text(json.dumps({"VPN_Autorise": ["198.51.100.0/25"]}))
    assert classer("198.51.100.5", str(f)) == "VPN_Autorise"
    assert classer("198.51.100.200", str(f)) == "Inconnue"
    assert classer("pas-une-ip", str(f)) == "Inconnue"
    assert classer("203.0.113.1", "") == "Inconnue"
