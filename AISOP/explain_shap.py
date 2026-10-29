import numpy as np
import pandas as pd
import joblib
import shap
import json

X_test_scaled = np.load("data/processed/X_test_scaled.npy")
y_test_binary = np.load("data/processed/y_test_binary.npy")

xgb_binary = joblib.load("models/xgboost_binary_deduped.joblib")

df_check = pd.read_csv("data/processed/wednesday_clean_deduped.csv")
feature_cols = [col for col in df_check.columns if col not in [" Label", "Label_binary", "Label_multiclass"]]

print(f"Features : {len(feature_cols)}")
print(f"X_test_scaled shape : {X_test_scaled.shape}")

print("Calcul de l'explainer SHAP...")
explainer = shap.TreeExplainer(xgb_binary)

X_sample = X_test_scaled[:100]
y_sample = y_test_binary[:100]

print("Calcul des valeurs SHAP sur 100 lignes...")
shap_values = explainer.shap_values(X_sample)

print(f"Shape des valeurs SHAP : {shap_values.shape}")

mean_abs_shap = np.abs(shap_values).mean(axis=0)
importance_df = pd.DataFrame({
    "feature": feature_cols,
    "importance_shap": mean_abs_shap
}).sort_values("importance_shap", ascending=False)

print("\nTop 10 features les plus influentes (SHAP) :")
print(importance_df.head(10).to_string(index=False))

joblib.dump(explainer, "models/shap_explainer_xgboost.joblib")
importance_df.to_csv("data/processed/shap_feature_importance.csv", index=False)

np.save("data/processed/shap_values_sample.npy", shap_values)
np.save("data/processed/shap_X_sample.npy", X_sample)

print("\nExplainer et résultats SHAP sauvegardés")
