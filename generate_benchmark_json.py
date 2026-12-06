import os, sys, json, joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, roc_curve, confusion_matrix

sys.path.append("backend")
from app.services.feature_extractor import extract_url_features

print("1. Loading 1,00,000 unseen test URLs...")
raw_df = pd.read_csv("data/raw/phishing_site_urls.csv").dropna()
url_col, label_col = raw_df.columns[0], raw_df.columns[1]
raw_df["y"] = raw_df[label_col].apply(lambda v: 1 if str(v).strip().lower() in ["bad", "phishing", "1"] else 0)

df_valid = raw_df[raw_df["y"] == 0].sample(100000, random_state=42)
df_phish = raw_df[raw_df["y"] == 1].sample(100000, random_state=42)
sample_df = pd.concat([df_valid, df_phish]).sample(frac=1, random_state=42).reset_index(drop=True)

X = pd.DataFrame([extract_url_features(u) for u in sample_df[url_col]])
y = sample_df["y"]
_, X_test, _, y_test = train_test_split(X, y, test_size=100000, stratify=y, random_state=42)

candidates = [
    ("XGBoost Classifier", "models/xgboost_model.joblib"),
    ("Gradient Boosting", "models/trained_model.joblib"),
    ("AdaBoost Classifier", "models/adaboost_model.joblib"),
    ("Logistic Regression", "models/logistic_model.joblib"),
]

results = []
for name, path in candidates:
    if not os.path.exists(path): continue
    print(f"2. Evaluating {name} on 1,00,000 URLs...")
    model = joblib.load(path)
    preds = model.predict(X_test)
    probs = model.predict_proba(X_test)[:, 1]
    fpr, tpr, _ = roc_curve(y_test, probs)
    idx = np.linspace(0, len(fpr) - 1, 60, dtype=int)
    roc_points = [{"fpr": round(float(fpr[i]), 4), "tpr": round(float(tpr[i]), 4)} for i in idx]
    tn, fp, fn, tp = confusion_matrix(y_test, preds).ravel()
    results.append({
        "model_name": name, "test_urls": int(len(y_test)),
        "accuracy": round(float(accuracy_score(y_test, preds)) * 100, 2),
        "precision": round(float(precision_score(y_test, preds)) * 100, 2),
        "recall": round(float(recall_score(y_test, preds)) * 100, 2),
        "f1_score": round(float(f1_score(y_test, preds)) * 100, 2),
        "roc_auc": round(float(roc_auc_score(y_test, probs)), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "risk_tiers": {
            "safe": int((probs < 0.30).sum()),
            "suspicious": int(((probs >= 0.30) & (probs <= 0.70)).sum()),
            "phishing": int((probs > 0.70).sum())
        },
        "roc_curve": roc_points
    })

with open("frontend/dist/benchmark_results.json", "w") as f:
    json.dump({"total_tested": 100000, "models": results}, f, indent=2)
print("Saved frontend/dist/benchmark_results.json successfully!")
