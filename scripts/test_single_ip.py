"""
test_single_ip.py
-----------------
Tests unitaires de l'API Flask /predict.

Couvre les 3 scénarios du dataset synthétique :
  • NORMAL     — comportement légitime (NIST / OWASP / RFC 1918 / UEBA)
  • SUSPICIOUS — 3 sous-scénarios : login_abuse, region_night, combined
  • ATTACK     — 3 sous-scénarios : login_brute, full_attack, stealth
"""

import requests

URL = "http://127.0.0.1:5000/predict"


def test(name: str, payload: dict) -> None:
    print(f"\n{'=' * 60}")
    print(f"Scénario : {name}")
    print(f"Payload  : {payload}")
    response = requests.post(URL, json=payload)
    if response.status_code == 200:
        result = response.json()
        print(f"  → predicted_class : {result['predicted_class']}")
        print(f"  → risk_score      : {result['risk_score']}")
        print(f"  → probabilities   : {result['probabilities']}")
    else:
        print(f"  ❌ Erreur {response.status_code} : {response.text}")


def run_all_tests() -> None:
    # =====================================================================
    # NORMAL
    # Justification :
    #   NIST     : previous_attempts=1 → aucun seuil d'alerte réseau
    #   OWASP    : failure_login=1 → erreur humaine normale
    #   RFC 1918 : network_type="interne" → source de confiance
    #   UEBA     : is_night=0 → connexion diurne normale
    # =====================================================================
    test(
        name="NORMAL — comportement légitime",
        payload={
            "ip_address":            "172.20.5.10",
            "previous_attempts":     1,
            "time_between_attempts": 900,
            "network_type":          "interne",
            "is_night":              0,
            "failure_login":         1,
        }
    )

    # =====================================================================
    # SUSPICIOUS — Scénario 1 : login_abuse
    # Justification OWASP OTG-AUTHN-003 :
    #   failure_login=7 ≥ 5 → seuil d'alerte brute-force déclenché,
    #   même si previous_attempts=2 est encore bas.
    #   Cas réel : attaquant qui pilonne l'authentification sans flood réseau.
    # =====================================================================
    test(
        name="SUSPICIOUS — login_abuse (OWASP : failure_login ≥ 5)",
        payload={
            "ip_address":            "41.230.55.12",
            "previous_attempts":     2,
            "time_between_attempts": 180,
            "network_type":          "externe",
            "is_night":              0,
            "failure_login":         7,
        }
    )

    # =====================================================================
    # SUSPICIOUS — Scénario 2 : connexion nocturne (UEBA)
    # Justification UEBA (Gartner 2015) :
    #   is_night=1 + network_type="externe" = signal suspect comportemental,
    #   même avec peu de tentatives réseau.
    #   Cas réel : utilisateur ou attaquant connecté hors des heures normales.
    # =====================================================================
    test(
        name="SUSPICIOUS — connexion nocturne externe (UEBA)",
        payload={
            "ip_address":            "196.180.10.77",
            "previous_attempts":     3,
            "time_between_attempts": 120,
            "network_type":          "externe",
            "is_night":              1,
            "failure_login":         4,
        }
    )

    # =====================================================================
    # SUSPICIOUS — Scénario 3 : combined
    # Justification NIST SP 800-94 + OWASP :
    #   Combinaison modérée : previous_attempts=6 + failure_login=5
    #   + time_between_attempts=60s (rate ≈ 0.1 req/s) + externe.
    #   Aucun seuil n'est franchement dépassé, mais le cumul est suspect.
    # =====================================================================
    test(
        name="SUSPICIOUS — combined (NIST + OWASP cumulés)",
        payload={
            "ip_address":            "85.14.200.33",
            "previous_attempts":     6,
            "time_between_attempts": 60,
            "network_type":          "externe",
            "is_night":              1,
            "failure_login":         5,
        }
    )

    # =====================================================================
    # ATTACK — Scénario 1 : login_brute
    # Justification OWASP OTG-AUTHN-003 :
    #   failure_login=15 ≥ 10 → brute-force mot de passe confirmé,
    #   même si previous_attempts=3 est encore bas.
    #   Cas réel : credential stuffing en début d'attaque —
    #   l'attaquant pilonne l'auth sans encore générer beaucoup de trafic réseau.
    # =====================================================================
    test(
        name="ATTACK — login_brute (OWASP : failure_login ≥ 10)",
        payload={
            "ip_address":            "45.33.120.5",
            "previous_attempts":     3,
            "time_between_attempts": 20,
            "network_type":          "externe",
            "is_night":              1,
            "failure_login":         15,
        }
    )

    # =====================================================================
    # ATTACK — Scénario 2 : full_attack
    # Justification NIST SP 800-94 :
    #   previous_attempts=25 ≥ 10 + time_between_attempts=5s
    #   → attempts_rate = 25/6 ≈ 4.2 req/s >> seuil critique 1.0 req/s
    #   + failure_login=20 ≥ 10 + externe + nuit.
    #   Tous les indicateurs dépassent les seuils critiques simultanément.
    # =====================================================================
    test(
        name="ATTACK — full_attack (NIST : rate critique + tous seuils dépassés)",
        payload={
            "ip_address":            "91.200.12.44",
            "previous_attempts":     25,
            "time_between_attempts": 5,
            "network_type":          "externe",
            "is_night":              1,
            "failure_login":         20,
        }
    )

    # =====================================================================
    # ATTACK — Scénario 3 : stealth (attaque furtive)
    # Justification UEBA (Gartner 2015) + OWASP :
    #   Attaque furtive : previous_attempts=8 modéré (discret pour éviter
    #   la détection NIST), mais failure_login=12 très élevé.
    #   Cas réel : slow brute-force / password spraying —
    #   l'attaquant espace ses requêtes réseau mais force intensément le MdP.
    # =====================================================================
    test(
        name="ATTACK — stealth (UEBA + OWASP : failure_login élevé malgré spacing)",
        payload={
            "ip_address":            "103.45.67.89",
            "previous_attempts":     8,
            "time_between_attempts": 90,
            "network_type":          "externe",
            "is_night":              1,
            "failure_login":         12,
        }
    )


if __name__ == "__main__":
    run_all_tests()