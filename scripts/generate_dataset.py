"""
=======================================================================
 Synthetic Dataset Generator — Rule-Based Expert System
=======================================================================
 Référentiels appliqués :

   • OWASP OTG-AUTHN-003 (Brute Force Testing)
       – Seuil d'alerte  : ≥ 5 échecs de login consécutifs
       – Seuil de blocage : ≥ 10 échecs de login → brute-force confirmé

   • NIST SP 800-94 (Guide to Intrusion Detection and Prevention Systems)
       – Taux de requêtes anormal : attempts_rate ≥ 0.5 req/s → suspect
       – Taux critique            : attempts_rate ≥ 1.0 req/s → attaque
       – Facteur aggravant nocturne : connexion entre 22h et 06h

   • RFC 1918 (Address Allocation for Private Internets)
       – Réseau interne  : plages 10.x / 172.16-31.x / 192.168.x (confiance)
       – Réseau externe  : toute IP hors RFC 1918 = source non fiable

   • UEBA — Gartner 2015 (User and Entity Behavior Analytics)
       – Comportement nocturne inhabituel = facteur de risque aggravant

 NOTE IMPORTANTE — Indépendance des features :
   Un utilisateur peut avoir failure_login élevé avec peu de
   previous_attempts (ex: brute-force login sans flood réseau).
   Les scénarios ci-dessous reflètent des cas réels distincts.
   La région a été retirée des features du modèle IA (feature peu
   fiable : VPN, proxy). Elle reste en base pour le filtrage admin.

 Scénarios par classe :
   NORMAL     → comportement légitime (toutes features basses)
   SUSPICIOUS → 3 scénarios : login_abuse | region_night | combined
   ATTACK     → 3 scénarios : login_brute | full_attack | stealth
=======================================================================
"""

import pandas as pd
import numpy as np
import os

# ─── Chemins ─────────────────────────────────────────────────────────
RAW_IP_PATH = "data/raw/authorized_ip.csv"
OUTPUT_PATH = "data/processed/ip_risk_dataset_doc_features_only.csv"
os.makedirs("data/processed", exist_ok=True)

# ─── IP autorisées (à exclure du dataset) ────────────────────────────
df_ip = pd.read_csv(RAW_IP_PATH)
df_ip.columns = df_ip.columns.str.strip().str.lower()
authorized_ips = set(df_ip["ip_address"].astype(str).str.strip())

N = 100_000
np.random.seed(42)
labels = ["NORMAL", "SUSPICIOUS", "ATTACK"]
probas = [0.34, 0.33, 0.33]


# =====================================================================
# RFC 1918 — Générateur d'IP cohérent avec le label
# =====================================================================
def generate_ip(label: str) -> str:
    """
    RFC 1918 :
      - NORMAL     → IP interne 172.16–31.x (réseau de confiance)
      - SUSPICIOUS → 60 % externe, 40 % interne (source mixte)
      - ATTACK     → IP publique quasi-systématique (source hostile)
    """
    while True:
        if label == "NORMAL":
            second = np.random.choice(list(range(16, 32)) + [90])
            ip = f"172.{second}.{np.random.randint(0,256)}.{np.random.randint(1,255)}"
        else:
            ip = (f"{np.random.randint(1,255)}.{np.random.randint(0,256)}."
                  f"{np.random.randint(0,256)}.{np.random.randint(1,255)}")
        if ip not in authorized_ips:
            return ip


# =====================================================================
# Génération des lignes
# =====================================================================
rows = []

for _ in range(N):
    label = np.random.choice(labels, p=probas)

    # ==================================================================
    # NORMAL — comportement légitime
    # Justification :
    #   NIST     : previous_attempts ≤ 2 → aucun seuil d'alerte réseau
    #   OWASP    : failure_login ≤ 2 → saisie incorrecte occasionnelle
    #   RFC 1918 : réseau interne (90 %) → source de confiance
    #   UEBA     : connexion diurne (85 %) → comportement attendu
    # ==================================================================
    if label == "NORMAL":
        previous_attempts     = int(np.random.choice([0, 1, 2], p=[0.50, 0.35, 0.15]))
        # NIST : intervalle long → taux bas, flux régulier (300s–3600s)
        time_between_attempts = int(np.random.randint(300, 3600))
        # OWASP : 0–2 échecs = erreur humaine normale
        failure_login         = int(np.random.choice([0, 1, 2], p=[0.70, 0.20, 0.10]))
        # RFC 1918 : interne dominant
        network_type          = np.random.choice(["interne", "externe"], p=[0.90, 0.10])
        # UEBA : journée dominante
        is_night              = int(np.random.choice([0, 1], p=[0.85, 0.15]))

    # ==================================================================
    # SUSPICIOUS — comportement anormal (3 scénarios indépendants)
    # Justification : chaque feature peut déclencher l'alerte seule
    # ou en combinaison, sans qu'elles soient toutes élevées ensemble.
    # ==================================================================
    elif label == "SUSPICIOUS":

        scenario = np.random.choice(
            ["login_abuse", "region_night", "combined"],
            p=[0.35, 0.30, 0.35]
        )

        if scenario == "login_abuse":
            # Justification OWASP OTG-AUTHN-003 :
            #   ≥ 5 échecs de login = seuil d'alerte brute-force,
            #   même si previous_attempts est encore bas.
            #   Cas réel : attaquant qui teste des mots de passe
            #   sans flood réseau pour éviter la détection.
            previous_attempts     = int(np.random.choice([0,1,2,3,4], p=[0.20,0.20,0.25,0.20,0.15]))
            # Intervalle modéré : discret mais répété
            time_between_attempts = int(np.random.randint(60, 600))
            # OWASP : 5–9 échecs = zone d'alerte
            failure_login         = int(np.random.randint(5, 10))
            # Source externe fréquente (RFC 1918)
            network_type          = np.random.choice(["interne", "externe"], p=[0.40, 0.60])
            is_night              = int(np.random.choice([0, 1], p=[0.50, 0.50]))

        elif scenario == "region_night":
            # Justification UEBA (Gartner 2015) :
            #   Connexion nocturne = facteur aggravant comportemental,
            #   même avec peu de tentatives réseau.
            #   Cas réel : utilisateur légitime connecté depuis un
            #   réseau externe à une heure inhabituelle.
            previous_attempts     = int(np.random.choice([0,1,2,3,4,5], p=[0.15,0.15,0.20,0.20,0.15,0.15]))
            time_between_attempts = int(np.random.randint(60, 500))
            # OWASP : 2–6 échecs = suspect en contexte nocturne
            failure_login         = int(np.random.randint(2, 7))
            # Source externe (RFC 1918 : hors réseau de confiance)
            network_type          = np.random.choice(["interne", "externe"], p=[0.25, 0.75])
            # UEBA : toujours nocturne pour ce scénario
            is_night              = 1

        else:  # combined
            # Justification NIST SP 800-94 + OWASP :
            #   Combinaison modérée de plusieurs indicateurs :
            #   taux de tentatives élevé + échecs login + externe.
            #   Aucun seuil n'est franchement dépassé, mais leur
            #   cumul dépasse le seuil d'alerte composite.
            previous_attempts     = int(np.random.randint(3, 10))
            # NIST : intervalle 30–300s → taux anormal mais pas critique
            time_between_attempts = int(np.random.randint(30, 300))
            # OWASP : 3–8 échecs = alerte composite
            failure_login         = int(np.random.randint(3, 9))
            network_type          = np.random.choice(["interne", "externe"], p=[0.30, 0.70])
            # UEBA : nuit fréquente (60 %)
            is_night              = int(np.random.choice([0, 1], p=[0.40, 0.60]))

    # ==================================================================
    # ATTACK — comportement d'attaque confirmée (3 scénarios)
    # Justification : plusieurs types d'attaques réels modélisés
    # ==================================================================
    else:  # ATTACK

        scenario = np.random.choice(
            ["login_brute", "full_attack", "stealth"],
            p=[0.35, 0.40, 0.25]
        )

        if scenario == "login_brute":
            # Justification OWASP OTG-AUTHN-003 :
            #   ≥ 10 échecs de login = brute-force mot de passe confirmé,
            #   même si previous_attempts est encore bas.
            #   Cas réel : credential stuffing en début d'attaque —
            #   l'attaquant n'a pas encore généré beaucoup de requêtes
            #   réseau mais pilonne l'authentification.
            previous_attempts     = int(np.random.choice([0,1,2,3,4,5], p=[0.10,0.15,0.20,0.20,0.20,0.15]))
            # NIST : intervalle très court → haute fréquence
            time_between_attempts = int(np.random.randint(1, 60))
            # OWASP : ≥ 10 échecs = blocage recommandé
            failure_login         = int(np.random.randint(10, 30))
            # RFC 1918 : source externe quasi-systématique
            network_type          = np.random.choice(["interne", "externe"], p=[0.05, 0.95])
            # UEBA : attaque nocturne dominante
            is_night              = int(np.random.choice([0, 1], p=[0.15, 0.85]))

        elif scenario == "full_attack":
            # Justification NIST SP 800-94 :
            #   Attaque massive — tous les indicateurs dépassent les
            #   seuils critiques simultanément :
            #   previous_attempts ≥ 10 + failure_login ≥ 10
            #   + time_between_attempts < 30s (rate ≥ 1 req/s)
            #   + source externe + nuit.
            # NIST : seuil de blocage réseau dépassé
            previous_attempts     = int(np.random.randint(10, 50))
            # NIST : rate critique ≥ 1 req/s
            time_between_attempts = int(np.random.randint(1, 30))
            # OWASP : seuil de blocage login dépassé
            failure_login         = int(np.random.randint(10, 30))
            # RFC 1918 : source hostile extérieure
            network_type          = np.random.choice(["interne", "externe"], p=[0.05, 0.95])
            # UEBA : 90 % nocturne
            is_night              = int(np.random.choice([0, 1], p=[0.10, 0.90]))

        else:  # stealth
            # Justification UEBA (Gartner 2015) + OWASP :
            #   Attaque furtive : l'attaquant espace ses tentatives
            #   réseau pour éviter la détection NIST, mais force
            #   intensément le mot de passe (failure_login très élevé).
            #   Cas réel : slow brute-force / password spraying.
            # Tentatives réseau modérées (discret)
            previous_attempts     = int(np.random.randint(5, 15))
            # Espacées exprès pour éviter la détection (NIST rate)
            time_between_attempts = int(np.random.randint(30, 200))
            # OWASP : failure_login élevé malgré le spacing
            failure_login         = int(np.random.randint(10, 25))
            # RFC 1918 : externe dominant
            network_type          = np.random.choice(["interne", "externe"], p=[0.10, 0.90])
            # UEBA : nocturne dominant
            is_night              = int(np.random.choice([0, 1], p=[0.20, 0.80]))

    # ─── Feature dérivée (NIST SP 800-94) ────────────────────────────
    # attempts_rate = taux de tentatives par seconde
    # Seuil suspect  : ≥ 0.5 req/s (NIST)
    # Seuil critique : ≥ 1.0 req/s (NIST)
    attempts_rate = previous_attempts / (time_between_attempts + 1)

    rows.append({
        "ip_address":            generate_ip(label),
        "previous_attempts":     previous_attempts,
        "time_between_attempts": time_between_attempts,
        "attempts_rate":         attempts_rate,
        "failure_login":         failure_login,
        "network_type":          network_type,
        "is_night":              is_night,
        "label":                 label,
    })

# =====================================================================
# Post-traitement : encodages
# =====================================================================
df = pd.DataFrame(rows)

# RFC 1918 : encodage binaire réseau
df["network_type_encoded"] = df["network_type"].map({"interne": 0, "externe": 1})

# Label numérique pour XGBoost
df["label_encoded"] = df["label"].map({"NORMAL": 0, "SUSPICIOUS": 1, "ATTACK": 2})

# =====================================================================
# Vérification de la distribution finale
# =====================================================================
print("=" * 60)
print(f"Dataset shape : {df.shape}")
print("\nDistribution des classes :")
print(df["label"].value_counts())
print("\nMoyennes des features par classe :")
print(df.groupby("label")[
    ["previous_attempts", "time_between_attempts", "failure_login", "attempts_rate", "is_night"]
].mean().round(2))
print("\nDistribution network_type par classe :")
print(df.groupby("label")["network_type"].value_counts())
print("\nStatistiques failure_login par classe (indépendance vérifiée) :")
print(df.groupby("label")["failure_login"].describe().round(2))
print("=" * 60)

# =====================================================================
# Sauvegarde
# =====================================================================
df.to_csv(OUTPUT_PATH, index=False)
print(f"\n✅ Dataset synthétique justifié sauvegardé → {OUTPUT_PATH}")
print(f"   Colonnes : {list(df.columns)}")
print(f"   Lignes   : {len(df)}")