import sys, os, json, joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, classification_report

sys.path.append("backend")
from app.services.feature_extractor import extract_url_features

print("1. Loading 1,00,000 URLs from data/raw/phishing_site_urls.csv...")
raw_df = pd.read_csv("data/raw/phishing_site_urls.csv").dropna()
url_col, label_col = raw_df.columns[0], raw_df.columns[1]

raw_df["y"] = raw_df[label_col].apply(lambda v: 1 if str(v).strip().lower() in ["bad", "phishing", "1"] else 0)

df_valid = raw_df[raw_df["y"] == 0].sample(50000, random_state=42)
df_phish = raw_df[raw_df["y"] == 1].sample(50000, random_state=42)
sample_df = pd.concat([df_valid, df_phish]).sample(frac=1, random_state=42).reset_index(drop=True)

print("2. Extracting lexical features for 1,00,000 URLs...")
X = pd.DataFrame([extract_url_features(u) for u in sample_df[url_col]])
y = sample_df["y"]

# 80,000 Train / 20,000 Test split
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

print(f"3. Training Gradient Boosting Classifier on {len(X_train):,} URLs (takes ~1-2 minutes)...")
model = GradientBoostingClassifier(
    n_estimators=150,
    learning_rate=0.1,
    max_depth=5,
    random_state=42
)
model.fit(X_train, y_train)

preds = model.predict(X_test)
acc = accuracy_score(y_test, preds)

print("\n================ GRADIENT BOOSTING RESULTS ================")
print(f"Test Accuracy (on {len(X_test):,} URLs): {acc*100:.2f}%")
print(classification_report(y_test, preds, target_names=["Valid (0)", "Phishing (1)"]))

os.makedirs("models", exist_ok=True)
joblib.dump(model, "models/trained_model.joblib")

metadata = {
    "version": "2.2.0-gb",
    "model_type": "GradientBoostingClassifier",
    "dataset_size": 100000,
    "accuracy": round(float(acc), 4),
    "feature_names": list(X.columns),
    "feature_importance": dict(zip(X.columns, [round(float(v), 4) for v in model.feature_importances_]))
}
with open("models/model_metadata.json", "w") as f:
    json.dump(metadata, f, indent=2)

print("Saved Gradient Boosting model to models/trained_model.joblib!")
