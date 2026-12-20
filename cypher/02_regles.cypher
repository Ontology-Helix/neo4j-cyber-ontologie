// Rôle : Ingénieur de contexte / Scientifique des données. Les 3 règles d'inférence déterministes, telles que l'API les joue
// (app/regles.py porte les mêmes textes). Toutes paramétrées ; identifiant d'alerte déterministe ⇒ rejouer ne duplique rien.

// RÈGLE 1 — clé valide utilisée depuis une adresse non répertoriée.
MATCH (k:CleAcces {empreinte: $empreinte})-[c:CONNEXION_DEPUIS]->(ip:AdresseIP {adresse: $adresse})
WHERE ip.classe_reseau = 'Inconnue' AND c.succes = true
MERGE (al:AlerteSecurite {id: 'ALERTE-IP-' + k.empreinte + '-' + ip.adresse})
ON CREATE SET al.severite = 'CRITIQUE', al.regle_violee = 'Cle_Valide_Sur_IP_Non_Repertoriee',
              al.horodatage = datetime(), al.statut = 'A_TRAITER'
MERGE (al)-[:CONCERNE_CLE]->(k)
MERGE (al)-[:ORIGINE_IP]->(ip)
RETURN al.id AS id, al.severite AS severite, al.regle_violee AS regle;

// RÈGLE 2 — actif critique joignable par une clé sans second facteur, ou posé sur un support non chiffré.
MATCH (k:CleAcces)-[:OUVRE_ACCES]->(h:Hote)-[:HEBERGE]->(a:ActifCritique)
WHERE k.second_facteur = false OR h.disque_chiffre = false OR a.chiffre_au_repos = false
MERGE (al:AlerteSecurite {id: 'CONFORMITE-' + a.id + '-' + h.ip + '-' + k.empreinte})
ON CREATE SET al.severite = 'CRITIQUE', al.regle_violee = 'Actif_Critique_Sans_2FA_Ou_Chiffrement_Repos',
              al.horodatage = datetime(), al.statut = 'A_TRAITER'
MERGE (al)-[:EXPOSE_ACTIF]->(a)
MERGE (al)-[:CONCERNE_CLE]->(k)
RETURN al.id AS id, a.nom AS actif, h.nom AS hote, k.empreinte AS cle;

// RÈGLE 3 — robot récidiviste : plus de $seuil essais sur la fenêtre, adresse inconnue (on ne bannit jamais un réseau connu).
MATCH (ip:AdresseIP {adresse: $adresse})-[t:TENTE_INTRUSION]->(h:Hote)
WHERE t.nb_essais > $seuil AND ip.classe_reseau = 'Inconnue'
SET ip.est_bannie = true
MERGE (al:AlerteSecurite {id: 'BOT-' + ip.adresse})
ON CREATE SET al.severite = 'HAUTE', al.regle_violee = 'Scan_BruteForce_Recidiviste',
              al.horodatage = datetime(), al.statut = 'A_TRAITER'
MERGE (al)-[:ORIGINE_IP]->(ip)
RETURN al.id AS id, ip.adresse AS adresse, h.nom AS cible;
