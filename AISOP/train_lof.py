import numpy as np
import joblib
from sklearn.neighbors import LocalOutlierFactor
from sklearn.metrics import classification_report, confusion_matrix
import time

X_train_scaled = np.load("data/processed/X_train_scaled.npy")
X_test_scaled = np.load("data/processed/X_test_scaled.npy")
y_train_binary = np.load("data/processed/y_train_binary.npy")
y_test_binary = np.load("data/processed/y_test_binary.npy")

X_train_benign = X_train_scaled[y_train_binary == 0]

start = time.time()

lof = LocalOutlierFactor(
    n_neighbors=20,
    contamination=0.1,
    novelty=True,
    n_jobs=-1
)

lof.fit(X_train_benign)

print(f"Entraînement terminé en {time.time() - start:.1f} secondes")

y_pred_lof = lof.predict(X_test_scaled)
y_pred_lof_binary = np.where(y_pred_lof == -1, 1, 0)

print(confusion_matrix(y_test_binary, y_pred_lof_binary))
print(classification_report(y_test_binary, y_pred_lof_binary, target_names=["Normal", "Anomalie"]))

joblib.dump(lof, "models/lof_deduped.joblib")
print("Modèle LOF sauvegardé")
