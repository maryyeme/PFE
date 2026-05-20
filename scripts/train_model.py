"""
train_model.py
--------------
Entraînement du modèle XGBoost sur le dataset synthétique justifié.
"""

import os
import sys
import pandas as pd
import joblib

from sklearn.compose import ColumnTransformer
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import OneHotEncoder, StandardScaler
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report,
    confusion_matrix,
    accuracy_score
)
from xgboost import XGBClassifier

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.config import (
    FEATURES,
    TARGET_NAMES,
    PROCESSED_DATASET_PATH,
    PREDICTIONS_PATH,
    MODEL_PATH,
    REVERSE_LABEL_MAP,
)
from src.predictor import compute_risk_score

os.makedirs("models", exist_ok=True)
os.makedirs("data/predictions", exist_ok=True)

# ─── Chargement ──────────────────────────────────────────────────────
df = pd.read_csv(PROCESSED_DATASET_PATH)

numeric_cols = ["previous_attempts", "time_between_attempts", "attempts_rate"]
categorical_cols = ["network_type"]

X = df[numeric_cols + categorical_cols]
y = df["label_encoded"]

# ─── Split stratifié ─────────────────────────────────────────────────
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.3, random_state=42, stratify=y
)

# ─── Preprocessing pipeline inspirée du notebook ───────────────────────
preprocessor = ColumnTransformer(
    transformers=[
        ("num", StandardScaler(), numeric_cols),
        (
            "cat",
            OneHotEncoder(sparse_output=False, handle_unknown="ignore"),
            categorical_cols,
        ),
    ],
    remainder="drop",
)

model = Pipeline([
    ("preprocessor", preprocessor),
    (
        "clf",
        XGBClassifier(
            n_estimators=250,
            max_depth=5,
            learning_rate=0.06,
            objective="multi:softprob",
            num_class=3,
            eval_metric="mlogloss",
            random_state=42,
        ),
    ),
])

model.fit(X_train, y_train)

# ─── Évaluation ──────────────────────────────────────────────────────
y_pred = model.predict(X_test)

print("Accuracy:", accuracy_score(y_test, y_pred))
print("\nClassification report:")
print(classification_report(y_test, y_pred, target_names=TARGET_NAMES))
print("\nConfusion matrix:")
print(confusion_matrix(y_test, y_pred))

# ─── Risk scores sur le jeu de test ──────────────────────────────────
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
    predicted_class = REVERSE_LABEL_MAP[int(y_pred[i])]
    risk_scores.append(compute_risk_score(row_data, predicted_class))

# ─── Sauvegarde des résultats ─────────────────────────────────────────
resultats = X_test.copy()
resultats["true_label"]           = y_test.values
resultats["predicted_label"]      = y_pred
resultats["risk_score"]           = risk_scores
resultats["true_label_name"]      = resultats["true_label"].map(REVERSE_LABEL_MAP)
resultats["predicted_label_name"] = resultats["predicted_label"].map(REVERSE_LABEL_MAP)

resultats.to_csv(PREDICTIONS_PATH, index=False)
joblib.dump(model, MODEL_PATH)

print(f"\nFichiers sauvegardés :")
print(f"  - {PREDICTIONS_PATH}")
print(f"  - {MODEL_PATH}")