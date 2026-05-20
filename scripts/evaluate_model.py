"""
evaluate_model.py
-----------------
Évaluation visuelle du modèle XGBoost :
  - Courbe d'apprentissage (Log Loss + Accuracy)
  - Matrice de confusion
  - Importance des variables
  - Distribution du risk_score global et par classe

Référentiels appliqués dans les commentaires :
  NIST SP 800-94 / OWASP OTG-AUTHN-003 / RFC 1918 / UEBA Gartner 2015
"""

import pandas as pd
import matplotlib.pyplot as plt

from sklearn.model_selection import train_test_split
from sklearn.metrics import ConfusionMatrixDisplay

from xgboost import XGBClassifier, plot_importance

import sys
import os

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.config import (
    FEATURES,
    TARGET_NAMES,
    PROCESSED_DATASET_PATH,
    REVERSE_LABEL_MAP,
)
from src.predictor import compute_risk_score

# =====================================================================
# CHARGEMENT DU DATASET
# =====================================================================
df = pd.read_csv(PROCESSED_DATASET_PATH)

X = df[FEATURES]
y = df["label_encoded"]

# =====================================================================
# SPLIT STRATIFIÉ
# =====================================================================
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, random_state=42, stratify=y
)

# =====================================================================
# ENTRAÎNEMENT AVEC EVAL SET (pour les courbes)
# =====================================================================
model_viz = XGBClassifier(
    n_estimators=250,
    max_depth=5,
    learning_rate=0.06,
    objective="multi:softprob",
    num_class=3,
    eval_metric=["mlogloss", "merror"],
    random_state=42,
)

model_viz.fit(
    X_train,
    y_train,
    eval_set=[
        (X_train, y_train),
        (X_test,  y_test),
    ],
    verbose=False,
)

results = model_viz.evals_result()

# =====================================================================
# 1. COURBE D'APPRENTISSAGE — LOG LOSS
# =====================================================================
plt.figure(figsize=(8, 5))
plt.plot(results["validation_0"]["mlogloss"], label="Train loss")
plt.plot(results["validation_1"]["mlogloss"], label="Validation loss")
plt.xlabel("Itérations")
plt.ylabel("Log loss")
plt.title("Courbe d'apprentissage — Log Loss")
plt.legend()
plt.grid(True)
plt.tight_layout()
plt.show()

# =====================================================================
# 2. COURBE D'APPRENTISSAGE — ACCURACY
# =====================================================================
train_acc = [1 - e for e in results["validation_0"]["merror"]]
val_acc   = [1 - e for e in results["validation_1"]["merror"]]

plt.figure(figsize=(8, 5))
plt.plot(train_acc, label="Train accuracy")
plt.plot(val_acc,   label="Validation accuracy")
plt.xlabel("Itérations")
plt.ylabel("Accuracy")
plt.title("Courbe d'apprentissage — Accuracy")
plt.legend()
plt.grid(True)
plt.tight_layout()
plt.show()

# =====================================================================
# 3. MATRICE DE CONFUSION
# =====================================================================
y_pred_viz = model_viz.predict(X_test)

ConfusionMatrixDisplay.from_predictions(
    y_test,
    y_pred_viz,
    display_labels=TARGET_NAMES,
    values_format="d",
    xticks_rotation=45,
)
plt.title("Matrice de confusion — Validation")
plt.tight_layout()
plt.show()

# =====================================================================
# 4. IMPORTANCE DES VARIABLES
# =====================================================================
plt.figure(figsize=(9, 6))
plot_importance(
    model_viz,
    importance_type="gain",
    max_num_features=len(FEATURES),
    height=0.5,
)
plt.title("Importance des variables — XGBoost (gain)")
plt.tight_layout()
plt.show()

# =====================================================================
# 5. CALCUL DES RISK SCORES SUR LE JEU DE TEST
# =====================================================================
risk_scores = []

for i in range(len(X_test)):
    original_row = df.iloc[X_test.index[i]]

    row_data = {
        "previous_attempts":     original_row["previous_attempts"],
        "time_between_attempts": original_row["time_between_attempts"],
        "network_type":          original_row["network_type"],
        "is_night":              original_row["is_night"],
        "failure_login":         original_row.get("failure_login", 0),
    }

    predicted_class = REVERSE_LABEL_MAP[int(y_pred_viz[i])]
    score = compute_risk_score(row_data, predicted_class)
    risk_scores.append(score)

# =====================================================================
# 6. DISTRIBUTION GLOBALE DU RISK SCORE
# =====================================================================
plt.figure(figsize=(8, 5))
plt.hist(risk_scores, bins=40, color="steelblue", edgecolor="white")
plt.xlabel("Risk score")
plt.ylabel("Nombre d'observations")
plt.title("Distribution globale du risk_score")
plt.grid(True)
plt.tight_layout()
plt.show()

# =====================================================================
# 7. DISTRIBUTION DU RISK SCORE PAR CLASSE
# =====================================================================
risk_df = pd.DataFrame({
    "risk_score":  risk_scores,
    "true_label":  y_test.values,
})
risk_df["true_label_name"] = risk_df["true_label"].map(REVERSE_LABEL_MAP)

colors = {"NORMAL": "green", "SUSPICIOUS": "orange", "ATTACK": "red"}

plt.figure(figsize=(9, 5))
for label in TARGET_NAMES:
    subset = risk_df[risk_df["true_label_name"] == label]
    plt.hist(
        subset["risk_score"],
        bins=30,
        alpha=0.5,
        label=label,
        color=colors[label],
    )
plt.xlabel("Risk score")
plt.ylabel("Nombre d'observations")
plt.title("Distribution du risk_score par classe")
plt.legend()
plt.grid(True)
plt.tight_layout()
plt.show()

# =====================================================================
# 8. TABLEAU D'IMPORTANCE DES VARIABLES
# =====================================================================
importance_df = pd.DataFrame({
    "feature":    FEATURES,
    "importance": model_viz.feature_importances_,
}).sort_values(by="importance", ascending=False)

print("\n" + "=" * 50)
print("Importance des variables (gain) :")
print("=" * 50)
print(importance_df.to_string(index=False))

# =====================================================================
# 9. STATISTIQUES RISK SCORE PAR CLASSE
# =====================================================================
print("\n" + "=" * 50)
print("Statistiques risk_score par classe :")
print("=" * 50)
print(risk_df.groupby("true_label_name")["risk_score"].describe().round(3))