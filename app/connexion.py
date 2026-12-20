# Rôle : Administrateur de bases (DBA) + Développeur Python. Connexion unique au graphe, lue dans l'environnement.
"""Initialise Neontology depuis NEO4J_URI / NEO4J_USERNAME / NEO4J_PASSWORD (aucune valeur en dur) et pose les contraintes."""
from __future__ import annotations

from pathlib import Path

from neontology import GraphConnection, init_neontology

CONTRAINTES = Path(__file__).resolve().parents[1] / "cypher" / "01_contraintes.cypher"


def ouvrir() -> GraphConnection:
    """Ouvre la connexion (variables d'environnement) et rejoue les contraintes : IF NOT EXISTS, donc sans effet si posées."""
    init_neontology()
    gc = GraphConnection()
    for ordre in CONTRAINTES.read_text(encoding="utf-8").split(";"):
        lignes = [l for l in ordre.splitlines() if l.strip() and not l.strip().startswith("//")]
        if lignes:
            gc.evaluate_query_single("\n".join(lignes))
    return gc
