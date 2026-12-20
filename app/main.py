# Rôle : Développeur Python (FastAPI, contrat OpenAPI strict) + Ingénieur de contexte (règles jouées à chaque événement).
"""API de veille cyber : la couche cinétique. Les sondes POSTent ce qu'elles observent ; l'API met le graphe à jour
(Neontology, MERGE idempotent) puis joue AUSSITÔT la règle concernée et rend les alertes créées.

Lancer : `uvicorn app.main:app --reload` (variables NEO4J_URI, NEO4J_USERNAME, NEO4J_PASSWORD ; voir .env.exemple).
"""
from __future__ import annotations

import hmac
import os
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from pydantic import BaseModel, Field

from app import regles
from app.ontology_models import (
    ActifCritiqueNode,
    AdresseIPNode,
    CleAccesNode,
    ConnexionDepuisRel,
    HebergeRel,
    HoteNode,
    OuvreAccesRel,
    TenteIntrusionRel,
)
from app.reseaux import INCONNUE, classer

VERSION = "1.0.0"
_ETAT: dict = {"gc": None, "dernier_evenement": None}


@asynccontextmanager
async def _vie(_: FastAPI):
    from app.connexion import ouvrir

    _ETAT["gc"] = ouvrir()
    yield
    _ETAT["gc"].close()


app = FastAPI(title="neo4j-cyber-ontologie", version=VERSION, lifespan=_vie,
              description="Ontologie de veille cyber en graphe : clés, hôtes, actifs, adresses, alertes.")


def _gc():
    if _ETAT["gc"] is None:
        raise HTTPException(503, "graphe non connecté")
    return _ETAT["gc"]


def _lignes(cypher: str, params: dict | None = None) -> list[dict]:
    res = _gc().evaluate_query(cypher, params or {})
    return [dict(r) for r in (res.records_raw or [])]


def _jeton(x_sonde_jeton: Optional[str] = Header(default=None)) -> None:
    """Si SONDE_JETON est posé, toute écriture l'exige (comparaison à temps constant). Sans lui : mode démonstration."""
    attendu = os.environ.get("SONDE_JETON", "")
    if attendu and not (x_sonde_jeton and hmac.compare_digest(x_sonde_jeton, attendu)):
        raise HTTPException(401, "jeton de sonde absent ou faux")


def _maintenant() -> datetime:
    return datetime.now(timezone.utc)


def _second_facteur(type_cle: str) -> Optional[bool]:
    """Mesurable sur la clé publique : les types sk-* exigent une clé matérielle. Type inconnu ⇒ None (non mesuré)."""
    if not type_cle or type_cle == "inconnu":
        return None
    return type_cle.startswith("sk-")


# ── Contrats ────────────────────────────────────────────────────────────────────────────────────────────────────────────


class Alerte(BaseModel):
    id: str
    severite: str
    regle_violee: str
    statut: Optional[str] = None


class EvenementConnexion(BaseModel):
    empreinte: str = Field(examples=["SHA256:DemoCleAlpha0000000000000000000000000000000"])
    type_cle: str = Field(default="inconnu", examples=["ssh-ed25519"])
    adresse_ip: str = Field(examples=["203.0.113.10"])
    hote_nom: str = Field(examples=["Serveur-Alpha"])
    hote_ip: str = Field(examples=["198.51.100.42"])
    utilisateur: str = Field(default="root")
    succes: bool = True
    horodatage: Optional[datetime] = None


class ReponseConnexion(BaseModel):
    classe_reseau: str
    alertes: list[Alerte]


class EvenementIntrusion(BaseModel):
    adresse_ip: str = Field(examples=["203.0.113.66"])
    hote_nom: str = Field(examples=["Serveur-Alpha"])
    hote_ip: str = Field(examples=["198.51.100.42"])
    nb_essais: int = Field(ge=0, examples=[73])
    service: str = "sshd"
    bannie_constatee: Optional[bool] = Field(default=None, description="État relevé par la sonde (fail2ban) ; None = non relevé")


class ReponseIntrusion(BaseModel):
    classe_reseau: str
    est_bannie: bool
    action: Literal["bannir", "aucune"]
    alertes: list[Alerte]


class CleInventaire(BaseModel):
    empreinte: str
    type_cle: str = "inconnu"
    privilege: str = "root"
    restreinte_ip: Optional[bool] = None
    sans_passphrase: Optional[bool] = None


class ActifInventaire(BaseModel):
    id: str
    nom: str
    niveau_sensibilite: Literal["CRITIQUE", "ELEVE", "MODERE"] = "ELEVE"
    chiffre_au_repos: Optional[bool] = None


class Inventaire(BaseModel):
    hote_nom: str = Field(examples=["Serveur-Alpha"])
    hote_ip: str = Field(examples=["198.51.100.42"])
    disque_chiffre: Optional[bool] = None
    crowdsec_actif: Optional[bool] = None
    actifs: list[ActifInventaire] = []
    cles: list[CleInventaire] = []


class ReponseInventaire(BaseModel):
    actifs: int
    cles: int
    alertes: list[Alerte]


class CheminAttaque(BaseModel):
    actif_id: str
    actif: str
    sensibilite: Optional[str] = None
    hote: str
    hote_ip: str
    cle: str
    privilege: Optional[str] = None
    causes: list[str]


class Etat(BaseModel):
    version: str
    graphe: Literal["connecte", "absent"]
    noeuds: dict[str, int]
    alertes_a_traiter: int
    dernier_evenement: Optional[datetime] = None


# ── Routes ──────────────────────────────────────────────────────────────────────────────────────────────────────────────


_CLES_PRIMAIRES = {"Hote": "ip", "CleAcces": "empreinte", "AdresseIP": "adresse"}


def _poser(label: str, cle: str, **mesures) -> None:
    """SET explicite des seules mesures RÉELLEMENT relevées (None ignoré). Label pris dans une liste fermée, valeurs en
    paramètres : aucune donnée de la sonde n'entre dans le texte Cypher."""
    props = {k: v for k, v in mesures.items() if v is not None}
    if props:
        _lignes(f"MATCH (n:{label} {{{_CLES_PRIMAIRES[label]}: $cle}}) SET n += $props", {"cle": cle, "props": props})


def _hote(nom: str, ip: str, **mesures) -> HoteNode:
    h = HoteNode(ip=ip, nom=nom)
    h.merge()
    _poser("Hote", ip, **mesures)
    return h


@app.post("/sonde/connexion-ssh", response_model=ReponseConnexion, dependencies=[Depends(_jeton)])
def connexion_ssh(ev: EvenementConnexion) -> ReponseConnexion:
    """Connexion observée (journal sshd). Met à jour clé, adresse, hôte ; joue la règle 1 sur ce couple clé/adresse."""
    quand = ev.horodatage or _maintenant()
    classe = classer(ev.adresse_ip)
    hote = _hote(ev.hote_nom, ev.hote_ip)
    cle = CleAccesNode(empreinte=ev.empreinte, type_cle=ev.type_cle, second_facteur=_second_facteur(ev.type_cle))
    cle.merge()
    ip = AdresseIPNode(adresse=ev.adresse_ip, classe_reseau=classe)
    ip.merge()
    ConnexionDepuisRel(source=cle, target=ip, horodatage=quand, succes=ev.succes).merge()
    if ev.succes:
        OuvreAccesRel(source=cle, target=hote, privilege="root" if ev.utilisateur == "root" else "utilisateur").merge()
    _ETAT["dernier_evenement"] = quand
    alertes = [Alerte(id=r["id"], severite=r["severite"], regle_violee=r["regle"])
               for r in _lignes(regles.REGLE_1_IP_INCONNUE, {"empreinte": ev.empreinte, "adresse": ev.adresse_ip})]
    return ReponseConnexion(classe_reseau=classe, alertes=alertes)


@app.post("/sonde/intrusion-bot", response_model=ReponseIntrusion, dependencies=[Depends(_jeton)])
def intrusion_bot(ev: EvenementIntrusion) -> ReponseIntrusion:
    """Tentatives sshd/fail2ban d'une adresse. Au-delà de 50 essais (adresse inconnue) : est_bannie = True, alerte HAUTE,
    et l'API rend action « bannir » — c'est la SONDE, sur l'hôte, qui applique le bannissement (voir README §3)."""
    classe = classer(ev.adresse_ip)
    hote = _hote(ev.hote_nom, ev.hote_ip)
    ip = AdresseIPNode(adresse=ev.adresse_ip, classe_reseau=classe)
    ip.merge()
    _poser("AdresseIP", ev.adresse_ip, est_bannie=ev.bannie_constatee)
    TenteIntrusionRel(source=ip, target=hote, nb_essais=ev.nb_essais, service=ev.service).merge()
    _ETAT["dernier_evenement"] = _maintenant()
    lignes = _lignes(regles.REGLE_3_ROBOT, {"adresse": ev.adresse_ip, "seuil": regles.SEUIL_ROBOT})
    alertes = [Alerte(id=r["id"], severite="HAUTE", regle_violee="Scan_BruteForce_Recidiviste") for r in lignes]
    declenchee = bool(lignes)
    action = "bannir" if declenchee and not ev.bannie_constatee else "aucune"
    return ReponseIntrusion(classe_reseau=classe, est_bannie=declenchee or bool(ev.bannie_constatee), action=action,
                            alertes=alertes)


@app.post("/sonde/inventaire", response_model=ReponseInventaire, dependencies=[Depends(_jeton)])
def inventaire(inv: Inventaire) -> ReponseInventaire:
    """Posture d'un hôte : chiffrement, actifs hébergés, clés autorisées. Joue la règle 2 (zéro confiance)."""
    hote = _hote(inv.hote_nom, inv.hote_ip, disque_chiffre=inv.disque_chiffre, crowdsec_actif=inv.crowdsec_actif)
    for a in inv.actifs:
        actif = ActifCritiqueNode(**a.model_dump(exclude_none=True))
        actif.merge()
        HebergeRel(source=hote, target=actif).merge()
    for c in inv.cles:
        cle = CleAccesNode(empreinte=c.empreinte, type_cle=c.type_cle, second_facteur=_second_facteur(c.type_cle))
        cle.merge()
        _poser("CleAcces", c.empreinte, sans_passphrase=c.sans_passphrase)
        OuvreAccesRel(source=cle, target=hote, privilege=c.privilege, restreinte_ip=c.restreinte_ip).merge()
    _ETAT["dernier_evenement"] = _maintenant()
    alertes = [Alerte(id=r["id"], severite="CRITIQUE", regle_violee="Actif_Critique_Sans_2FA_Ou_Chiffrement_Repos")
               for r in _lignes(regles.REGLE_2_ZERO_TRUST)]
    return ReponseInventaire(actifs=len(inv.actifs), cles=len(inv.cles), alertes=alertes)


@app.get("/audit/attack-paths", response_model=list[CheminAttaque])
def chemins_attaque() -> list[CheminAttaque]:
    """Tous les actifs critiques joignables par une clé sans second facteur, ou posés sur un support non chiffré."""
    return [CheminAttaque(**r) for r in _lignes(regles.CHEMINS_ATTAQUE)]


@app.get("/alertes", response_model=list[Alerte])
def alertes(statut: Optional[str] = Query(default="A_TRAITER")) -> list[Alerte]:
    q = ("MATCH (al:AlerteSecurite) WHERE $statut IS NULL OR al.statut = $statut "
         "RETURN al.id AS id, al.severite AS severite, al.regle_violee AS regle_violee, al.statut AS statut ORDER BY al.id")
    return [Alerte(**r) for r in _lignes(q, {"statut": statut})]


@app.get("/etat", response_model=Etat)
def etat() -> Etat:
    """Preuve de vie : graphe joint, comptes par label, alertes à traiter, dernier événement reçu."""
    try:
        lignes = _lignes("MATCH (n) UNWIND labels(n) AS l RETURN l AS label, count(*) AS n")
        a_traiter = _lignes("MATCH (al:AlerteSecurite {statut:'A_TRAITER'}) RETURN count(al) AS n")[0]["n"]
    except HTTPException:
        return Etat(version=VERSION, graphe="absent", noeuds={}, alertes_a_traiter=0)
    return Etat(version=VERSION, graphe="connecte", noeuds={r["label"]: r["n"] for r in lignes},
                alertes_a_traiter=a_traiter, dernier_evenement=_ETAT["dernier_evenement"])
