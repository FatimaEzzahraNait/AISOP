import os
import json
import numpy as np
import pandas as pd
import joblib
import time
from dotenv import load_dotenv
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sklearn.model_selection import train_test_split
from src.database.models import Base, Log, Prediction, Alerte

load_dotenv()
engine = create_engine(os.getenv("DATABASE_URL"))
Session = sessionmaker(bind=engine)
session = Session()

print("Chargement des modèles...")
scaler = joblib.load("data/processed/scaler.joblib")
iso_forest = joblib.load("models/isolation_forest_deduped.joblib")
lof = joblib.load("models/lof_deduped.joblib")
xgb_binary = joblib.load("models/xgboost_binary_deduped.joblib")
xgb_multi = joblib.load("models/xgboost_multiclass_deduped.joblib")

with open("data/processed/label_mapping.json") as f:
    label_mapping = json.load(f)

print("Chargement des données...")
df_check = pd.read_csv("data/processed/wednesday_clean_deduped.csv")
df_check["Label_multiclass"] = df_check[" Label"].astype("category").cat.codes
feature_cols = [col for col in df_check.columns if col not in [" Label", "Label_binary", "Label_multiclass"]]
X = df_check[feature_cols]
y_multiclass = df_check["Label_multiclass"]

X_train_raw, X_test_raw = train_test_split(
    X, test_size=0.2, random_state=42, stratify=y_multiclass
)

X_test_scaled = scaler.transform(X_test_raw)

print("Calcul des prédictions (les 4 modèles)...")
start = time.time()

iso_pred = iso_forest.predict(X_test_scaled)
iso_pred_binary = np.where(iso_pred == -1, 1, 0)
iso_scores = iso_forest.decision_function(X_test_scaled)

lof_pred = lof.predict(X_test_scaled)
lof_pred_binary = np.where(lof_pred == -1, 1, 0)
lof_scores = lof.decision_function(X_test_scaled)

xgb_binary_pred = xgb_binary.predict(X_test_scaled)
xgb_multi_pred = xgb_multi.predict(X_test_scaled)

print(f"Prédictions calculées en {time.time() - start:.1f} secondes")

print("Insertion en base...")
insert_start = time.time()
n = len(X_test_raw)

for i in range(n):
    row_raw = X_test_raw.iloc[i]

    log = Log(
        source="cicids2017",
        destination_port=int(row_raw[" Destination Port"]),
        flow_duration=float(row_raw[" Flow Duration"]),
        features=row_raw.to_dict()
    )
    session.add(log)
    session.flush()

    pred_iso = Prediction(
        log_id=log.id,
        model_name="isolation_forest",
        prediction_binary=int(iso_pred_binary[i]),
        anomaly_score=float(iso_scores[i])
    )
    session.add(pred_iso)

    pred_lof = Prediction(
        log_id=log.id,
        model_name="lof",
        prediction_binary=int(lof_pred_binary[i]),
        anomaly_score=float(lof_scores[i])
    )
    session.add(pred_lof)

    pred_xgb = Prediction(
        log_id=log.id,
        model_name="xgboost",
        prediction_binary=int(xgb_binary_pred[i]),
        prediction_multiclass=label_mapping[str(xgb_multi_pred[i])]
    )
    session.add(pred_xgb)
    session.flush()

    if pred_xgb.prediction_binary == 1:
        alerte = Alerte(
            prediction_id=pred_xgb.id,
            severite="moyen",
            statut="nouvelle"
        )
        session.add(alerte)

    if (i + 1) % 5000 == 0:
        session.commit()
        print(f"{i + 1}/{n} logs insérés ({time.time() - insert_start:.0f}s écoulées)")

session.commit()
print(f"Terminé : {n} logs insérés en {time.time() - insert_start:.0f} secondes")
