# Rôle : Ingénieur de données (modèle) + Développeur Python (Pydantic v2 / Neontology).
# Ce fichier démontre une ontologie de sécurité typée : chaque nœud a UNE clé métier (sa propriété primaire, contrainte
# d'unicité en base) et chaque relation porte un sens métier lisible de gauche à droite.
"""Ontologie de veille cyber : hôtes, actifs critiques, clés d'accès, adresses IP, alertes.

Trois états de vérité : un booléen de sécurité vaut True, False, ou None (« non mesuré »). On n'écrit jamais False par défaut
sur une propriété qu'aucune sonde n'a mesurée : une absence de mesure n'est pas une preuve de sécurité.

Les mesures de posture (chiffrement, passphrase, bannissement) sont posées À LA CRÉATION seulement par Neontology, puis mises
à jour par un SET explicite quand une sonde les a réellement mesurées (app.main._poser). Sans cela, un simple événement de
connexion, qui ne sait rien du disque, écraserait la mesure d'inventaire par « non mesuré ».
"""
from __future__ import annotations

from datetime import datetime
from typing import ClassVar, Literal, Optional

from neontology import BaseNode, BaseRelationship
from pydantic import Field

Severite = Literal["CRITIQUE", "HAUTE", "MOYENNE", "INFO"]
StatutAlerte = Literal["A_TRAITER", "EN_COURS", "TRAITEE", "FAUX_POSITIF"]


def _a_la_creation() -> dict:
    """Propriété posée au premier MERGE seulement (ON CREATE SET) : la date de première observation ne bouge plus."""
    return {"set_on_create": True}


# ── Nœuds ────────────────────────────────────────────────────────────────────────────────────────────────────────────────


class HoteNode(BaseNode):
    """Serveur ou poste de la flotte. Clé : son adresse IP (unique dans la flotte observée)."""

    __primarylabel__: ClassVar[str] = "Hote"
    __primaryproperty__: ClassVar[str] = "ip"

    ip: str
    nom: str
    disque_chiffre: Optional[bool] = Field(default=None, json_schema_extra=_a_la_creation())  # disque système chiffré au repos (LUKS…) ; None = non mesuré
    crowdsec_actif: Optional[bool] = Field(default=None, json_schema_extra=_a_la_creation())  # moteur de réputation partagée présent sur l'hôte


class ActifCritiqueNode(BaseNode):
    """Ce qu'on protège : un dépôt de code, une base, un coffre. Clé : identifiant stable choisi par l'exploitant."""

    __primarylabel__: ClassVar[str] = "ActifCritique"
    __primaryproperty__: ClassVar[str] = "id"

    id: str
    nom: str
    niveau_sensibilite: Literal["CRITIQUE", "ELEVE", "MODERE"] = "ELEVE"
    chiffre_au_repos: Optional[bool] = None  # mesuré sur le volume qui porte l'actif, pas déduit de l'hôte


class CleAccesNode(BaseNode):
    """Clé SSH ou jeton. Clé : empreinte (SHA256:…) — jamais la clé elle-même, jamais la partie privée."""

    __primarylabel__: ClassVar[str] = "CleAcces"
    __primaryproperty__: ClassVar[str] = "empreinte"

    empreinte: str
    type_cle: str = "inconnu"                 # ssh-ed25519, sk-ssh-ed25519@openssh.com, jeton…
    sans_passphrase: Optional[bool] = Field(default=None, json_schema_extra=_a_la_creation())  # non mesurable côté serveur : déclaré par la sonde du poste, sinon None
    second_facteur: Optional[bool] = None     # mesurable : une clé sk-* exige une clé matérielle
    expiration: Optional[datetime] = Field(default=None, json_schema_extra=_a_la_creation())  # None pour une clé SSH = immortelle


class AdresseIPNode(BaseNode):
    """Adresse réseau vue dans les journaux. Clé : l'adresse."""

    __primarylabel__: ClassVar[str] = "AdresseIP"
    __primaryproperty__: ClassVar[str] = "adresse"

    adresse: str
    asn: Optional[str] = None
    classe_reseau: str = "Inconnue"           # LigneFixe, VPN_Autorise, Mobile, Connue_Historique… ou Inconnue
    est_bannie: bool = Field(default=False, json_schema_extra=_a_la_creation())  # True seulement quand le bannissement est APPLIQUÉ (voir README §3)
    premiere_vue: datetime = Field(default_factory=datetime.utcnow, json_schema_extra=_a_la_creation())


class AlerteSecuriteNode(BaseNode):
    """Alerte produite par une règle d'inférence. Clé : identifiant déterministe (règle + objets), donc rejouable."""

    __primarylabel__: ClassVar[str] = "AlerteSecurite"
    __primaryproperty__: ClassVar[str] = "id"

    id: str
    severite: Severite
    regle_violee: str
    horodatage: datetime = Field(default_factory=datetime.utcnow, json_schema_extra=_a_la_creation())
    statut: StatutAlerte = Field(default="A_TRAITER", json_schema_extra=_a_la_creation())


# ── Relations ────────────────────────────────────────────────────────────────────────────────────────────────────────────


class HebergeRel(BaseRelationship):
    """(:Hote)-[:HEBERGE]->(:ActifCritique)"""

    __relationshiptype__: ClassVar[str] = "HEBERGE"
    source: HoteNode
    target: ActifCritiqueNode


class OuvreAccesRel(BaseRelationship):
    """(:CleAcces)-[:OUVRE_ACCES {privilege}]->(:Hote) : cette clé ouvre une session sur cet hôte."""

    __relationshiptype__: ClassVar[str] = "OUVRE_ACCES"
    source: CleAccesNode
    target: HoteNode
    privilege: str = "utilisateur"            # root, utilisateur, lecture…
    restreinte_ip: Optional[bool] = None      # option from= posée sur la clé autorisée


class ConnexionDepuisRel(BaseRelationship):
    """(:CleAcces)-[:CONNEXION_DEPUIS {horodatage, succes}]->(:AdresseIP) — agrégée : une relation par couple clé/adresse."""

    __relationshiptype__: ClassVar[str] = "CONNEXION_DEPUIS"
    source: CleAccesNode
    target: AdresseIPNode
    horodatage: datetime                       # dernière connexion observée
    succes: bool = True
    premiere: datetime = Field(default_factory=datetime.utcnow, json_schema_extra=_a_la_creation())


class TenteIntrusionRel(BaseRelationship):
    """(:AdresseIP)-[:TENTE_INTRUSION {nb_essais, service}]->(:Hote) — nb_essais = compte sur la fenêtre de la sonde."""

    __relationshiptype__: ClassVar[str] = "TENTE_INTRUSION"
    source: AdresseIPNode
    target: HoteNode
    nb_essais: int = Field(ge=0)
    service: str = "sshd"
