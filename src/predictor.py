"""
predictor.py
------------
Pipeline de prédiction : features → XGBoost → risk_score → JSON.

compute_risk_score :
  Calcul du score de risque basé sur OWASP + NIST + RFC 1918 + UEBA.
  La région est exclue du calcul (feature peu fiable : VPN/proxy).
"""

import joblib
from src.config import MODEL_PATH, REVERSE_LABEL_MAP
from src.preprocessing import build_features

model = joblib.load(MODEL_PATH)


def compute_risk_score(data: dict, predicted_class: str) -> float:
    """
    Calcule un score de risque entre 0.0 et 1.0.

    Composantes et justifications :

      1. previous_attempts (NIST SP 800-94)
           < 3   : trafic normal → +0.03
           3–9   : seuil d'alerte réseau → +0.10
           ≥ 10  : seuil de blocage réseau → +0.18
           ≥ 20  : attaque massive → +0.25

      2. failure_login (OWASP OTG-AUTHN-003)
           0–1   : erreur humaine normale → +0.02
           2–4   : zone d'alerte → +0.10
           ≥ 5   : seuil d'alerte brute-force → +0.15
           ≥ 10  : seuil de blocage brute-force → +0.20

      3. attempts_rate (NIST SP 800-94 — taux de requêtes)
           < 0.1 : taux normal → +0.02
           ≥ 0.1 : taux anormal → +0.08
           ≥ 0.5 : taux élevé → +0.15
           ≥ 1.0 : taux critique → +0.22

      4. network_type (RFC 1918)
           interne : source de confiance → +0.04
           externe : source non fiable → +0.15

      5. is_night (UEBA — Gartner 2015)
           nuit (22h–06h) : facteur aggravant → +0.10

      6. predicted_class (bonus modèle XGBoost)
           NORMAL     → +0.02
           SUSPICIOUS → +0.12
           ATTACK     → +0.25
    """
    score = 0.0

    previous_attempts     = int(data["previous_attempts"])
    time_between_attempts = float(data["time_between_attempts"])
    network_type          = str(data["network_type"]).lower()
    is_night              = int(data["is_night"])
    failure_login         = int(data.get("failure_login", 0))

    attempts_rate = previous_attempts / (time_between_attempts + 1)

    # ─── 1. previous_attempts (NIST SP 800-94) ───────────────────────
    if previous_attempts >= 20:   score += 0.25
    elif previous_attempts >= 10: score += 0.18
    elif previous_attempts >= 3:  score += 0.10
    else:                          score += 0.03

    # ─── 2. failure_login (OWASP OTG-AUTHN-003) ──────────────────────
    if failure_login >= 10:        score += 0.20
    elif failure_login >= 5:       score += 0.15
    elif failure_login >= 2:       score += 0.10
    else:                          score += 0.02

    # ─── 3. attempts_rate (NIST SP 800-94) ───────────────────────────
    if attempts_rate >= 1.0:       score += 0.22
    elif attempts_rate >= 0.5:     score += 0.15
    elif attempts_rate >= 0.1:     score += 0.08
    else:                          score += 0.02

    # ─── 4. network_type (RFC 1918) ──────────────────────────────────
    if network_type == "externe":  score += 0.15
    else:                          score += 0.04

    # ─── 5. is_night (UEBA — Gartner 2015) ───────────────────────────
    if is_night == 1:              score += 0.10

    # ─── 6. Bonus classe prédite (XGBoost) ───────────────────────────
    if predicted_class == "ATTACK":       score += 0.25
    elif predicted_class == "SUSPICIOUS": score += 0.12
    else:                                  score += 0.02   # NORMAL

    return min(round(score, 4), 1.0)


def predict_ip(data: dict) -> dict:
    """
    Pipeline complet : features → XGBoost → risk_score → réponse JSON.
    """
    row             = build_features(data)
    proba           = model.predict_proba(row)[0]
    pred            = int(model.predict(row)[0])
    predicted_class = REVERSE_LABEL_MAP[pred]

    risk_score = compute_risk_score(data, predicted_class)

    return {
        "ip_address":      data.get("ip_address"),
        "predicted_class": predicted_class,
        "risk_score":      risk_score,
        "probabilities": {
            REVERSE_LABEL_MAP[i]: round(float(p), 4)
            for i, p in enumerate(proba)
        }
    }