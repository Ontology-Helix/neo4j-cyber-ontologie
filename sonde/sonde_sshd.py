#!/usr/bin/env python3
# Rôle : Ingénieur de données (collecte) + DBA (exploitation). Bibliothèque standard seulement : tourne sur tout hôte Linux.
"""Sonde d'hôte : lit le journal sshd, fail2ban, le chiffrement des disques et les clés autorisées, puis POSTe ce qu'elle a
MESURÉ à l'API. Elle n'envoie que ce qui a changé depuis son dernier passage (fichier d'état), jamais une clé privée.

Usage :
  sonde_sshd.py --api http://127.0.0.1:8095 --hote-nom Serveur-Alpha --hote-ip 198.51.100.42 [--actifs actifs.json]
                [--fenetre-jours 30] [--appliquer-bannissements] [--etat /var/lib/neo4j-cyber/etat.json]
  sonde_sshd.py --relais "ssh -i <clé> root@<hôte-api>" …   # transport par commande : lot NDJSON sur l'entrée standard
  sonde_sshd.py --analyser-journal fichier.json             # lecture seule d'un export journalctl -o json (épreuves)
Jeton d'écriture : variable SONDE_JETON (jamais en argument : il apparaîtrait dans la liste des processus).
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

RE_ACCEPTE = re.compile(r"Accepted publickey for (\S+) from (\S+) port \d+ \S+: (\S+) (SHA256:\S+)")
RE_ECHEC = re.compile(r"(?:Failed \S+ for (?:invalid user )?\S+|Invalid user \S* ?|authenticating user \S+) from (\S+) port")
RE_ECHEC_PREAUTH = re.compile(r"Connection closed by authenticating user \S+ (\S+) port \d+ \[preauth\]")
TYPES = {"ED25519": "ssh-ed25519", "RSA": "ssh-rsa", "ECDSA": "ecdsa-sha2-nistp256",
         "ED25519-SK": "sk-ssh-ed25519@openssh.com", "ECDSA-SK": "sk-ecdsa-sha2-nistp256@openssh.com"}
DELAI = 30  # secondes, pour chaque sous-processus (§30.44 : aucun enfant sans délai)


def analyser(lignes) -> tuple[dict, Counter]:
    """Rend ({(empreinte, ip, utilisateur, type): dernier_horodatage}, Counter(ip → échecs)) à partir d'entrées journalctl JSON."""
    connexions: dict = {}
    echecs: Counter = Counter()
    for brut in lignes:
        try:
            e = json.loads(brut)
        except (json.JSONDecodeError, TypeError):
            continue
        msg = e.get("MESSAGE") or ""
        if not isinstance(msg, str):
            continue
        quand = datetime.fromtimestamp(int(e.get("__REALTIME_TIMESTAMP", "0")) / 1e6, timezone.utc).isoformat()
        m = RE_ACCEPTE.search(msg)
        if m:
            utilisateur, ip, typ, fp = m.groups()
            cle = (fp, ip, utilisateur, TYPES.get(typ.upper(), typ.lower()))
            connexions[cle] = max(connexions.get(cle, quand), quand)
            continue
        m = RE_ECHEC.search(msg) or RE_ECHEC_PREAUTH.search(msg)
        if m:
            echecs[m.group(1)] += 1
    return connexions, echecs


def _cmd(args: list[str]) -> str:
    try:
        return subprocess.run(args, capture_output=True, text=True, timeout=DELAI).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def journal(jours: int) -> list[str]:
    for unite in ("ssh", "sshd"):
        sortie = _cmd(["journalctl", "-u", unite, "--since", f"-{jours}d", "-o", "json", "--no-pager"])
        if sortie.strip():
            return sortie.splitlines()
    return []


def bannies() -> set[str] | None:
    """Adresses bannies par fail2ban (prison sshd). None si fail2ban est absent : non mesuré, pas « aucune »."""
    if not shutil.which("fail2ban-client"):
        return None
    m = re.search(r"Banned IP list:\s*(.*)", _cmd(["fail2ban-client", "status", "sshd"]))
    return set(m.group(1).split()) if m else None


def _chiffre(cible: str) -> bool | None:
    """Le volume qui porte `cible` est-il sur un périphérique chiffré (type crypt dans la chaîne lsblk) ?"""
    source = _cmd(["findmnt", "-no", "SOURCE", "--target", cible]).strip()
    if not source:
        return None
    chaine = _cmd(["lsblk", "-s", "-no", "TYPE", source]).split()
    return ("crypt" in chaine) if chaine else None


def cles_autorisees(fichier: Path) -> list[dict]:
    """Empreintes des clés autorisées (jamais la clé), avec la présence d'une restriction d'adresse (option from=)."""
    sortie = []
    if not fichier.is_file():
        return sortie
    for ligne in fichier.read_text(encoding="utf-8", errors="replace").splitlines():
        ligne = ligne.strip()
        if not ligne or ligne.startswith("#"):
            continue
        r = subprocess.run(["ssh-keygen", "-lf", "-"], input=ligne, capture_output=True, text=True, timeout=DELAI)
        m = re.search(r"(SHA256:\S+).*\((\S+)\)\s*$", r.stdout.strip())
        if not m:
            continue
        options = ligne.split(" ", 1)[0] if not re.match(r"^(ssh-|ecdsa-|sk-)", ligne) else ""
        sortie.append({"empreinte": m.group(1), "type_cle": TYPES.get(m.group(2).upper(), m.group(2).lower()),
                       "privilege": "root" if fichier.parts[:2] == ("/", "root") else "utilisateur",
                       "restreinte_ip": "from=" in options})
    return sortie


class Transport:
    """HTTP direct vers l'API, ou lot NDJSON passé à une commande (relais ssh à commande forcée)."""

    def __init__(self, api: str | None, relais: str | None):
        self.api, self.relais, self.lot = api, relais, []
        self.jeton = os.environ.get("SONDE_JETON", "")

    def poster(self, chemin: str, corps: dict) -> dict | None:
        if self.relais:
            self.lot.append({"chemin": chemin, "corps": corps})
            return None
        req = urllib.request.Request(self.api.rstrip("/") + chemin, data=json.dumps(corps).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "X-Sonde-Jeton": self.jeton})
        with urllib.request.urlopen(req, timeout=DELAI) as r:
            return json.loads(r.read())

    def vider(self) -> list[dict]:
        if not self.relais or not self.lot:
            return []
        ndjson = "\n".join(json.dumps(x) for x in self.lot) + "\n"
        r = subprocess.run(self.relais.split(), input=ndjson, capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            raise RuntimeError(f"relais rc={r.returncode}")
        return [json.loads(l) for l in r.stdout.splitlines() if l.strip()]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api"), p.add_argument("--relais"), p.add_argument("--hote-nom"), p.add_argument("--hote-ip")
    p.add_argument("--actifs", help="JSON [{id, nom, niveau_sensibilite, chemin}] : chiffrement mesuré sur le chemin")
    p.add_argument("--fenetre-jours", type=int, default=30)
    p.add_argument("--etat", default="/var/lib/neo4j-cyber/etat-sonde.json")
    p.add_argument("--appliquer-bannissements", action="store_true")
    p.add_argument("--analyser-journal")
    a = p.parse_args()

    if a.analyser_journal:
        connexions, echecs = analyser(Path(a.analyser_journal).read_text(encoding="utf-8").splitlines())
        print(json.dumps({"connexions": len(connexions), "adresses_en_echec": len(echecs), "echecs": sum(echecs.values())}))
        return 0
    if not (a.hote_nom and a.hote_ip and (a.api or a.relais)):
        p.error("--hote-nom, --hote-ip et --api ou --relais sont requis")

    t = Transport(a.api, a.relais)
    etat_f = Path(a.etat)
    avant = json.loads(etat_f.read_text()) if etat_f.is_file() else {"echecs": {}, "connexions": {}}
    hote = {"hote_nom": a.hote_nom, "hote_ip": a.hote_ip}

    actifs = []
    if a.actifs and Path(a.actifs).is_file():
        for x in json.loads(Path(a.actifs).read_text(encoding="utf-8")):
            actifs.append({k: x[k] for k in ("id", "nom", "niveau_sensibilite") if k in x} |
                          {"chiffre_au_repos": _chiffre(x["chemin"]) if x.get("chemin") else None})
    t.poster("/sonde/inventaire", hote | {"disque_chiffre": _chiffre("/"), "crowdsec_actif": bool(shutil.which("cscli")),
                                         "actifs": actifs, "cles": cles_autorisees(Path("/root/.ssh/authorized_keys"))})

    connexions, echecs = analyser(journal(a.fenetre_jours))
    ban = bannies()
    envoyees = {"connexions": 0, "intrusions": 0, "bannissements": 0}
    for (fp, ip, util, typ), quand in connexions.items():
        k = f"{fp}|{ip}"
        if avant["connexions"].get(k) == quand:
            continue
        t.poster("/sonde/connexion-ssh", hote | {"empreinte": fp, "type_cle": typ, "adresse_ip": ip, "utilisateur": util,
                                                 "succes": True, "horodatage": quand})
        avant["connexions"][k] = quand
        envoyees["connexions"] += 1
    reponses = []
    for ip, n in echecs.items():
        constatee = None if ban is None else ip in ban
        if avant["echecs"].get(ip) == [n, constatee]:
            continue
        r = t.poster("/sonde/intrusion-bot", hote | {"adresse_ip": ip, "nb_essais": n, "service": "sshd",
                                                      "bannie_constatee": constatee})
        if r is not None:
            reponses.append((ip, r))
        avant["echecs"][ip] = [n, constatee]
        envoyees["intrusions"] += 1
    reponses += [(x.get("adresse_ip"), x) for x in t.vider() if x.get("action")]
    if a.appliquer_bannissements and ban is not None:
        for ip, r in reponses:
            if r.get("action") == "bannir" and ip:
                if subprocess.run(["fail2ban-client", "set", "sshd", "banip", ip], capture_output=True,
                                  timeout=DELAI).returncode == 0:
                    envoyees["bannissements"] += 1
                    avant["echecs"].pop(ip, None)   # au prochain passage, l'état banni constaté remonte au graphe
    etat_f.parent.mkdir(parents=True, exist_ok=True)
    etat_f.write_text(json.dumps(avant))
    print(json.dumps({"horodatage": datetime.now(timezone.utc).isoformat(), "hote": a.hote_nom} | envoyees |
                     {"adresses_en_echec": len(echecs), "fail2ban": ban is not None}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
