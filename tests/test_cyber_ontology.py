# Rôle : Développeur Python + Ingénieur de contexte. Les règles d'alerte jouées contre un vrai graphe, données fictives RFC 5737.
"""Règle 1 (adresse inconnue), règle 2 (zéro confiance), règle 3 (robot), idempotence, et non-écrasement des mesures."""

SERVEUR = {"hote_nom": "Serveur-Alpha", "hote_ip": "198.51.100.42"}
CLE = "SHA256:DemoCleAlpha0000000000000000000000000000000"
CLE_SK = "SHA256:DemoCleMaterielle000000000000000000000000000"


def _connexion(client, ip, cle=CLE, type_cle="ssh-ed25519"):
    r = client.post("/sonde/connexion-ssh", json=SERVEUR | {"empreinte": cle, "type_cle": type_cle, "adresse_ip": ip})
    assert r.status_code == 200, r.text
    return r.json()


def test_regle1_cle_valide_sur_ip_inconnue_alerte_critique(client):
    rep = _connexion(client, "203.0.113.10")
    assert rep["classe_reseau"] == "Inconnue"
    assert [a["severite"] for a in rep["alertes"]] == ["CRITIQUE"]
    assert rep["alertes"][0]["regle_violee"] == "Cle_Valide_Sur_IP_Non_Repertoriee"


def test_regle1_reseau_connu_ne_declenche_rien(client):
    rep = _connexion(client, "192.0.2.7")
    assert rep["classe_reseau"] == "LigneFixe" and rep["alertes"] == []


def test_rejouer_ne_duplique_ni_noeud_ni_alerte(client):
    _connexion(client, "203.0.113.10")
    avant = client.get("/etat").json()["noeuds"]
    _connexion(client, "203.0.113.10")
    assert client.get("/etat").json()["noeuds"] == avant
    assert len([a for a in client.get("/alertes").json() if "203.0.113.10" in a["id"]]) == 1


def _inventaire(client, disque, type_cle, cle=CLE, chiffre=True):
    r = client.post("/sonde/inventaire", json=SERVEUR | {
        "disque_chiffre": disque, "crowdsec_actif": False,
        "actifs": [{"id": "demo-moat", "nom": "Moat-Demo", "niveau_sensibilite": "CRITIQUE", "chiffre_au_repos": chiffre}],
        "cles": [{"empreinte": cle, "type_cle": type_cle, "privilege": "root", "restreinte_ip": False}]})
    assert r.status_code == 200, r.text
    return r.json()


def test_regle2_cle_sans_second_facteur_expose_l_actif(client):
    rep = _inventaire(client, disque=True, type_cle="ssh-ed25519")
    assert [a["regle_violee"] for a in rep["alertes"]] == ["Actif_Critique_Sans_2FA_Ou_Chiffrement_Repos"]
    chemins = client.get("/audit/attack-paths").json()
    assert [(c["actif"], c["causes"]) for c in chemins] == [("Moat-Demo", ["cle_sans_second_facteur"])]


def test_regle2_disque_non_chiffre_expose_meme_avec_cle_materielle(client):
    _inventaire(client, disque=False, type_cle="sk-ssh-ed25519@openssh.com", cle=CLE_SK)
    chemins = client.get("/audit/attack-paths").json()
    assert [c["causes"] for c in chemins] == [["disque_hote_non_chiffre"]]


def test_regle2_cle_materielle_sur_support_chiffre_aucun_chemin(client):
    rep = _inventaire(client, disque=True, type_cle="sk-ssh-ed25519@openssh.com", cle=CLE_SK)
    assert rep["alertes"] == [] and client.get("/audit/attack-paths").json() == []


def test_un_evenement_de_connexion_n_efface_pas_la_mesure_d_inventaire(client):
    _inventaire(client, disque=False, type_cle="sk-ssh-ed25519@openssh.com", cle=CLE_SK)
    _connexion(client, "192.0.2.7", cle=CLE_SK, type_cle="sk-ssh-ed25519@openssh.com")
    assert [c["causes"] for c in client.get("/audit/attack-paths").json()] == [["disque_hote_non_chiffre"]]


def _intrusion(client, ip, n, constatee=None):
    r = client.post("/sonde/intrusion-bot", json=SERVEUR | {"adresse_ip": ip, "nb_essais": n, "bannie_constatee": constatee})
    assert r.status_code == 200, r.text
    return r.json()


def test_regle3_robot_au_dela_de_50_essais_banni_et_alerte(client):
    rep = _intrusion(client, "203.0.113.66", 73)
    assert rep["est_bannie"] is True and rep["action"] == "bannir"
    assert [a["regle_violee"] for a in rep["alertes"]] == ["Scan_BruteForce_Recidiviste"]


def test_regle3_sous_le_seuil_rien(client):
    rep = _intrusion(client, "203.0.113.67", 50)
    assert rep["est_bannie"] is False and rep["action"] == "aucune" and rep["alertes"] == []


def test_regle3_ne_bannit_jamais_un_reseau_connu(client):
    rep = _intrusion(client, "192.0.2.8", 500)
    assert rep["action"] == "aucune" and rep["alertes"] == []


def test_regle3_deja_banni_par_fail2ban_pas_de_seconde_action(client):
    rep = _intrusion(client, "203.0.113.68", 120, constatee=True)
    assert rep["est_bannie"] is True and rep["action"] == "aucune" and len(rep["alertes"]) == 1


def test_jeton_exige_quand_pose(client, monkeypatch):
    monkeypatch.setenv("SONDE_JETON", "jeton-epreuve")
    assert client.post("/sonde/intrusion-bot", json=SERVEUR | {"adresse_ip": "203.0.113.69", "nb_essais": 1}).status_code == 401
    ok = client.post("/sonde/intrusion-bot", headers={"X-Sonde-Jeton": "jeton-epreuve"},
                     json=SERVEUR | {"adresse_ip": "203.0.113.69", "nb_essais": 1})
    assert ok.status_code == 200
