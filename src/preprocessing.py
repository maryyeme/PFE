"""
preprocessing.py
----------------
Construit le vecteur de features à partir des données brutes reçues
par l'API Flask /predict.

Features produites (dans l'ordre de FEATURES défini dans config.py) :
  1. previous_attempts     — reçu tel quel
  2. time_between_attempts — reçu tel quel
  3. attempts_rate         — calculé : previous_attempts / (tba + 1)
                             NIST SP 800-94 : taux de requêtes
  4. network_type_encoded  — "interne"→0, "externe"→1 (RFC 1918)
  5. is_night              — reçu tel quel (UEBA)
  6. failure_login         — reçu tel quel (OWASP OTG-AUTHN-003)

La région n'est PAS une feature du modèle.
"""

import pandas as pd
from src.config import FEATURES, NETWORK_MAP


def build_features(data: dict) -> pd.DataFrame:
    """
    Transforme un dictionnaire de données brutes en DataFrame de features.

    Paramètres attendus (dict) :
      - previous_attempts     (int)
      - time_between_attempts (float)
      - network_type          (str)  : "interne" | "externe"
      - is_night              (int)  : 1 si 22h–06h, 0 sinon
      - failure_login         (int)  : échecs de login (OWASP)
    """
    previous_attempts     = int(data["previous_attempts"])
    time_between_attempts = float(data["time_between_attempts"])
    network_type          = str(data["network_type"]).lower()
    is_night              = int(data["is_night"])
    failure_login         = int(data.get("failure_login", 0))

    # Feature dérivée — NIST SP 800-94
    attempts_rate = previous_attempts / (time_between_attempts + 1)

    row = pd.DataFrame([{
        "previous_attempts":     previous_attempts,
        "time_between_attempts": time_between_attempts,
        "attempts_rate":         attempts_rate,
        "network_type_encoded":  NETWORK_MAP.get(network_type, 1),
        "is_night":              is_night,
        "failure_login":         failure_login,
    }])

    return row[FEATURES]