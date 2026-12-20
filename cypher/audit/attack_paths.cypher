// Rôle : DBA. Audit de plan de la requête la plus lue (GET /audit/attack-paths). Jouer d'abord EXPLAIN (plan sans exécution),
// puis PROFILE (db hits réels). Attendu : point d'entrée par NodeByLabelScan sur CleAcces (petit ensemble), jamais un
// produit cartésien. Les db hits mesurés sont notés dans le README §5.
EXPLAIN
MATCH p = (k:CleAcces)-[:OUVRE_ACCES]->(h:Hote)-[:HEBERGE]->(a:ActifCritique)
WHERE k.second_facteur = false OR h.disque_chiffre = false OR a.chiffre_au_repos = false
RETURN a.nom, h.nom, k.empreinte;

PROFILE
MATCH p = (k:CleAcces)-[:OUVRE_ACCES]->(h:Hote)-[:HEBERGE]->(a:ActifCritique)
WHERE k.second_facteur = false OR h.disque_chiffre = false OR a.chiffre_au_repos = false
RETURN a.nom, h.nom, k.empreinte;
