// Rôle : Ingénieur de données / DBA. Contraintes d'unicité AVANT tout chargement : chaque MERGE s'appuie sur un index unique,
// donc deux sondes qui écrivent en même temps ne créent jamais deux nœuds pour la même clé. Rejouable (IF NOT EXISTS).
CREATE CONSTRAINT hote_ip_unique IF NOT EXISTS FOR (h:Hote) REQUIRE h.ip IS UNIQUE;
CREATE CONSTRAINT actif_id_unique IF NOT EXISTS FOR (a:ActifCritique) REQUIRE a.id IS UNIQUE;
CREATE CONSTRAINT cle_fp_unique IF NOT EXISTS FOR (k:CleAcces) REQUIRE k.empreinte IS UNIQUE;
CREATE CONSTRAINT ip_addr_unique IF NOT EXISTS FOR (ip:AdresseIP) REQUIRE ip.adresse IS UNIQUE;
CREATE CONSTRAINT alerte_id_unique IF NOT EXISTS FOR (al:AlerteSecurite) REQUIRE al.id IS UNIQUE;
CREATE INDEX ip_classe IF NOT EXISTS FOR (ip:AdresseIP) ON (ip.classe_reseau);
CREATE INDEX alerte_statut IF NOT EXISTS FOR (al:AlerteSecurite) ON (al.statut);
