"""
config.py
---------
Configuration centrale du module IA.

Features retenues (6) — ordre identique à l'entraînement :
  1. previous_attempts     — NIST SP 800-94 (seuil réseau)
  2. time_between_attempts — NIST SP 800-94 (taux de requêtes)
  3. attempts_rate         — NIST SP 800-94 (feature dérivée)
  4. network_type_encoded  — RFC 1918 (interne=0 / externe=1)
  5. is_night              — UEBA Gartner 2015 (facteur nocturne)
  6. failure_login         — OWASP OTG-AUTHN-003 (échecs login)

Note : region_encoded a été retiré — feature peu fiable (VPN/proxy).
La région reste en base de données pour le filtrage admin/superadmin.
"""

# ─── Features du modèle ──────────────────────────────────────────────
FEATURES = [
    "previous_attempts",      # NIST  : nombre de tentatives réseau
    "time_between_attempts",  # NIST  : secondes depuis la dernière demande
    "attempts_rate",          # NIST  : previous_attempts / (tba + 1)
    "network_type_encoded",   # RFC 1918 : 0=interne, 1=externe
    "is_night",               # UEBA  : 1 si 22h–06h
    "failure_login",          # OWASP : nombre d'échecs de login
]

# ─── Labels ──────────────────────────────────────────────────────────
TARGET_NAMES = [
    "NORMAL",      # 0 — comportement légitime
    "SUSPICIOUS",  # 1 — alerte OWASP / NIST / UEBA
    "ATTACK",      # 2 — blocage OWASP / NIST
]

LABEL_MAP = {
    "NORMAL":     0,
    "SUSPICIOUS": 1,
    "ATTACK":     2,
}

REVERSE_LABEL_MAP = {
    0: "NORMAL",
    1: "SUSPICIOUS",
    2: "ATTACK",
}

# ─── Encodage réseau (RFC 1918) ───────────────────────────────────────
NETWORK_MAP = {
    "interne": 0,
    "externe": 1,
}

# ─── Chemins ─────────────────────────────────────────────────────────
MODEL_PATH             = "models/xgboost_ip_risk_model_multiclassV2.pkl"
RAW_IP_PATH            = "data/raw/authorized_ip.csv"
PROCESSED_DATASET_PATH = "data/processed/ip_risk_dataset_doc_features_only.csv"
PREDICTIONS_PATH       = "data/predictions/ip_risk_predictions_internal_multiclassV1.csv"