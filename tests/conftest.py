# Rôle : Développeur Python (épreuves). Instance Neo4j JETABLE seulement : jamais la base de l'exploitant.
"""Les épreuves de graphe exigent NEO4J_URI vers une instance d'épreuve (voir README §4). Elles n'effacent QUE leurs propres
objets : adresses des plages de documentation RFC 5737 et noms d'exemple, jamais le reste du graphe."""
import json
import os

import pytest

PLAGES = ("192.0.2.", "198.51.100.", "203.0.113.")


def _purger(gc):
    gc.evaluate_query(
        "MATCH (n) WHERE any(p IN $plages WHERE coalesce(n.ip, n.adresse, '') STARTS WITH p) "
        "OR n.empreinte STARTS WITH 'SHA256:Demo' OR n.id STARTS WITH 'demo-' "
        "OR any(p IN $plages WHERE n.id CONTAINS p) OR n.id CONTAINS 'SHA256:Demo' DETACH DELETE n",
        {"plages": list(PLAGES)})


@pytest.fixture()
def client(tmp_path, monkeypatch):
    if not os.environ.get("NEO4J_URI"):
        pytest.fail("NEO4J_URI absent : lancer l'instance d'épreuve (README §4). Une épreuve de graphe ne saute pas en silence.")
    reseaux = tmp_path / "reseaux.json"
    reseaux.write_text(json.dumps({"LigneFixe": ["192.0.2.0/24"]}))
    monkeypatch.setenv("RESEAUX_CONNUS", str(reseaux))
    monkeypatch.delenv("SONDE_JETON", raising=False)
    from fastapi.testclient import TestClient

    from app.main import _ETAT, app

    with TestClient(app) as c:
        _purger(_ETAT["gc"])
        yield c
        _purger(_ETAT["gc"])
