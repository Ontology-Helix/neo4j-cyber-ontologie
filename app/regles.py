# Rôle : Ingénieur de contexte. Les 3 règles d'inférence, en Cypher paramétré, jouées par l'API après chaque événement.
"""Règles déterministes : même graphe en entrée ⇒ mêmes alertes. Identifiant d'alerte calculé ⇒ rejouer ne duplique rien.

Les textes sont identiques à cypher/02_regles.cypher (une épreuve le vérifie) : un seul énoncé de chaque règle.
"""
from __future__ import annotations

from pathlib import Path

SEUIL_ROBOT = 50
_TEXTE = (Path(__file__).resolve().parents[1] / "cypher" / "02_regles.cypher").read_text(encoding="utf-8")


def _regle(numero: int) -> str:
    """Extrait la requête n de 02_regles.cypher (blocs séparés par une ligne « // RÈGLE n »)."""
    blocs = _TEXTE.split("// RÈGLE ")[1:]
    bloc = blocs[numero - 1]
    return "\n".join(l for l in bloc.splitlines()[1:] if not l.lstrip().startswith("//")).strip().rstrip(";")


REGLE_1_IP_INCONNUE = _regle(1)
REGLE_2_ZERO_TRUST = _regle(2)
REGLE_3_ROBOT = _regle(3)

CHEMINS_ATTAQUE = """
MATCH (k:CleAcces)-[o:OUVRE_ACCES]->(h:Hote)-[:HEBERGE]->(a:ActifCritique)
WHERE k.second_facteur = false OR h.disque_chiffre = false OR a.chiffre_au_repos = false
RETURN a.id AS actif_id, a.nom AS actif, a.niveau_sensibilite AS sensibilite, h.nom AS hote, h.ip AS hote_ip,
       k.empreinte AS cle, o.privilege AS privilege,
       [r IN [CASE WHEN k.second_facteur = false THEN 'cle_sans_second_facteur' END,
              CASE WHEN h.disque_chiffre = false THEN 'disque_hote_non_chiffre' END,
              CASE WHEN a.chiffre_au_repos = false THEN 'actif_non_chiffre_au_repos' END] WHERE r IS NOT NULL] AS causes
ORDER BY actif, hote, cle
"""
