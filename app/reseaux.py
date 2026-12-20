# Rôle : Ingénieur de données. Classe chaque adresse IP à partir d'un fichier de réseaux connus, tenu par l'exploitant.
"""Classement réseau d'une adresse : LigneFixe, VPN_Autorise, Mobile… ou « Inconnue » par défaut.

Le fichier (chemin dans RESEAUX_CONNUS) est un JSON {"<classe>": ["<cidr>", …]}. Il vit HORS du dépôt : il contient les
adresses réelles de l'exploitant. Sans fichier, toute adresse est « Inconnue » — choix volontaire : le défaut est l'alerte.
"""
from __future__ import annotations

import ipaddress
import json
import os
from functools import lru_cache
from pathlib import Path

INCONNUE = "Inconnue"


@lru_cache(maxsize=1)
def _reseaux(chemin: str) -> tuple[tuple[str, ipaddress._BaseNetwork], ...]:
    if not chemin or not Path(chemin).is_file():
        return ()
    brut = json.loads(Path(chemin).read_text(encoding="utf-8"))
    return tuple((classe, ipaddress.ip_network(c, strict=False)) for classe, cidrs in brut.items() for c in cidrs)


def classer(adresse: str, chemin: str | None = None) -> str:
    """Rend la classe du premier réseau qui contient l'adresse, sinon « Inconnue ». Adresse illisible ⇒ « Inconnue »."""
    try:
        ip = ipaddress.ip_address(adresse)
    except ValueError:
        return INCONNUE
    for classe, reseau in _reseaux(chemin if chemin is not None else os.environ.get("RESEAUX_CONNUS", "")):
        if ip.version == reseau.version and ip in reseau:
            return classe
    return INCONNUE
