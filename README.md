# neo4j-cyber-ontologie — veille cyber d'une flotte de serveurs, en graphe

> Dépôt du portfolio Plexus. Certification visée : Neo4j Graph Data Science (jamais « certifié » avant l'obtention).
> Toutes les données de ce dépôt sont des exemples : adresses des plages de documentation RFC 5737 (192.0.2.0/24,
> 198.51.100.0/24, 203.0.113.0/24), noms génériques (Serveur-Alpha, Moat-Demo). Aucune adresse ni aucun nom réel.

## 1. Ce que le module démontre

Des journaux de sécurité ne sont, au départ, que des lignes isolées : sshd, fail2ban, l'inventaire des clés. Ce module les
transforme en **graphe de chemins d'attaque**. Il répond en une requête à la question « quel actif critique est joignable,
par quelle clé, et pourquoi ce chemin est faible ? ». Trois règles déterministes produisent des alertes rejouables.

Rôles Neo4j : **Ingénieur de données** (modèle, contraintes, MERGE idempotent), **Développeur Python** (Neontology,
FastAPI, contrat OpenAPI), **Ingénieur de contexte** (règles d'inférence), **DBA** (déploiement borné, audit de plan).

## 2. Pourquoi ce modèle de graphe

```
(:CleAcces)-[:OUVRE_ACCES {privilege}]->(:Hote)-[:HEBERGE]->(:ActifCritique)
(:CleAcces)-[:CONNEXION_DEPUIS {horodatage, succes}]->(:AdresseIP)-[:TENTE_INTRUSION {nb_essais}]->(:Hote)
(:AlerteSecurite)-[:CONCERNE_CLE|ORIGINE_IP|EXPOSE_ACTIF]->(…)
```

- **Une clé métier par label**, contrainte d'unicité posée avant tout chargement (`cypher/01_contraintes.cypher`) :
  l'IP pour un hôte, l'**empreinte** pour une clé (jamais la clé elle-même), l'adresse pour une IP.
- **Le sens se lit de gauche à droite** : une clé *ouvre l'accès* à un hôte, qui *héberge* un actif. Un chemin d'attaque est
  alors un simple motif de longueur 2, sans algorithme.
- **Relations agrégées** : une seule `CONNEXION_DEPUIS` par couple clé/adresse, qui porte la dernière connexion et la
  première (`premiere`, posée à la création). *Écarté* : une relation par connexion. Sur un serveur exposé, cela fait des
  milliers d'arêtes par jour pour la même information, et des super-nœuds sur les adresses de robots.
- **Booléens à trois états** : `True`, `False` ou `None` (non mesuré). *Écarté* : `False` par défaut. Une propriété jamais
  mesurée ne doit pas passer pour « non chiffré », ni surtout pour « chiffré ».
- **L'alerte est un nœud**, pas une propriété. On peut lui donner un statut (à traiter, traitée, faux positif) et la relier
  aux objets qu'elle concerne, puis interroger « toutes les alertes de cette clé ».
- *Écarté* : un label par classe de réseau (`:LigneFixe`, `:VPN`). La classe change quand l'exploitant met à jour sa liste
  de réseaux ; une propriété indexée (`classe_reseau`) se recalcule à chaque événement, alors qu'un label se migre.

## 3. Les pièges évités

- **Écrasement d'une mesure par un événement qui n'en sait rien.** Neontology pose toutes les propriétés à chaque MERGE. Un
  événement de connexion, qui ignore le disque, aurait remis `disque_chiffre` à « non mesuré ». Les mesures de posture sont
  donc posées à la création, puis mises à jour par un `SET` explicite des seules valeurs réellement relevées. Une épreuve le
  vérifie (`test_un_evenement_de_connexion_n_efface_pas_la_mesure_d_inventaire`).
- **Requêtes non paramétrées** : aucune valeur venue d'une sonde n'entre dans le texte Cypher (`$empreinte`, `$adresse`).
  Le seul label variable est pris dans une liste fermée.
- **Doublons d'alertes** : l'identifiant d'alerte est calculé (règle + objets) et l'alerte est posée par `MERGE … ON CREATE`.
  Rejouer la même entrée ne crée rien ; une épreuve compare les comptes avant et après le rejeu.
- **« Banni » qui ne bannit rien** : `est_bannie = True` dans un graphe ne bloque aucun paquet. La règle 3 rend donc une
  **action** `bannir`, que la sonde applique sur l'hôte (`fail2ban-client set sshd banip`, option `--appliquer-bannissements`).
  Au passage suivant, la sonde remonte l'état réellement constaté.
- **Se bannir soi-même** : la règle 3 ne vise que les adresses de classe `Inconnue` ; une adresse d'un réseau connu n'est
  jamais bannie, quel que soit son nombre d'échecs.
- **Volume** : la sonde n'envoie que ce qui a changé depuis son dernier passage (fichier d'état), pas les 30 jours à chaque heure.
- **Secret dans la liste des processus** : le jeton de la sonde passe par une variable d'environnement, jamais en argument.

## 4. Comment le lancer

Instance Neo4j **d'épreuve**, séparée de toute base de travail (ici le Neo4j natif, ports 7475 et 7688, sans authentification,
écoute sur 127.0.0.1 seulement) :

```bash
python -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
cp .env.exemple .env          # NEO4J_URI=bolt://127.0.0.1:7688, NEO4J_PASSWORD si l'instance en exige un
export $(grep -v '^#' .env | xargs)
uvicorn app.main:app --reload --port 8095
```

Exemples de requêtes (données fictives) :

```bash
# Connexion réussie depuis une adresse inconnue → alerte CRITIQUE
curl -s -X POST localhost:8095/sonde/connexion-ssh -H 'Content-Type: application/json' -d '{
  "empreinte":"SHA256:DemoCleAlpha0000000000000000000000000000000","type_cle":"ssh-ed25519",
  "adresse_ip":"203.0.113.10","hote_nom":"Serveur-Alpha","hote_ip":"198.51.100.42"}'

# Posture : clé sans second facteur ouvrant root sur un hôte qui héberge un actif critique → règle 2
curl -s -X POST localhost:8095/sonde/inventaire -H 'Content-Type: application/json' -d '{
  "hote_nom":"Serveur-Alpha","hote_ip":"198.51.100.42","disque_chiffre":false,
  "actifs":[{"id":"demo-moat","nom":"Moat-Demo","niveau_sensibilite":"CRITIQUE","chiffre_au_repos":true}],
  "cles":[{"empreinte":"SHA256:DemoCleAlpha0000000000000000000000000000000","type_cle":"ssh-ed25519","privilege":"root"}]}'

# 73 échecs sshd d'un robot → est_bannie, alerte HAUTE, action « bannir »
curl -s -X POST localhost:8095/sonde/intrusion-bot -H 'Content-Type: application/json' -d '{
  "adresse_ip":"203.0.113.66","hote_nom":"Serveur-Alpha","hote_ip":"198.51.100.42","nb_essais":73}'

curl -s localhost:8095/audit/attack-paths     # chemins d'attaque, avec leurs causes
curl -s localhost:8095/alertes                # alertes à traiter
curl -s localhost:8095/etat                   # preuve de vie : comptes par label, dernier événement
```

Sonde sur un hôte Linux (bibliothèque standard seulement) :
`SONDE_JETON=… python3 sonde/sonde_sshd.py --api http://127.0.0.1:8095 --hote-nom Serveur-Alpha --hote-ip 198.51.100.42 --actifs conf/actifs.json`.

Épreuves : `pytest -q` (les épreuves de graphe exigent `NEO4J_URI` ; elles n'effacent que leurs propres objets).
Contrat : après une modification d'API, régénérer `openapi.json`
(`python -c "import json; from app.main import app; print(json.dumps(app.openapi(), indent=2, ensure_ascii=False))" > openapi.json`).
Audit de plan : `cypher-shell -a bolt://127.0.0.1:7688 -f cypher/audit/attack_paths.cypher`.

## 5. Ce qui a été mesuré

Voir la section « Mesures » en fin de fichier : elle est remplie après exécution réelle, jamais avant.

## 6. Comment le présenter à un client

**Le problème** : une entreprise a des journaux d'accès, mais personne ne relie « cette clé s'est connectée d'une adresse
jamais vue » à « cette clé ouvre root sur le serveur qui porte la base clients ». **La démonstration en 3 minutes** : (1) on
pousse l'inventaire d'un serveur fictif, le chemin d'attaque apparaît avec sa cause ; (2) une connexion depuis une adresse
inconnue produit une alerte critique, et la rejouer n'en produit pas une deuxième ; (3) un robot dépasse 50 essais et la
sonde le bannit pour de vrai. **Le gain** n'est chiffré qu'après mesure chez le client (délai de détection avant/après).

## 7. Trois questions d'entretien

1. **Pourquoi une contrainte d'unicité avant le premier MERGE ?** Sans elle, MERGE fait un balayage du label et deux écritures
   concurrentes peuvent créer deux nœuds pour la même clé. La contrainte crée l'index unique qui rend le MERGE rapide et sûr.
2. **Pourquoi l'identifiant d'alerte est-il calculé plutôt qu'aléatoire ?** Pour que la règle soit idempotente : même graphe en
   entrée, même alerte en sortie. On peut rejouer les règles toutes les heures sans gonfler la file d'alertes.
3. **Pourquoi `None` plutôt que `False` pour une mesure absente ?** Parce que la règle 2 alerte sur `= false`. Un `False` par
   défaut créerait des alertes fausses, et un `True` par défaut masquerait des expositions réelles. `None` signifie « à mesurer ».

---

## Mesures

Non joué à la rédaction. Les comptes, les db hits du `PROFILE` et les durées sont inscrits ici après exécution réelle.
