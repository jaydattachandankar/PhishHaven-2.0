import sys, os, json, joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

sys.path.append("backend")
from app.services.feature_extractor import extract_features

print("Loading raw URLs...")
raw_df = pd.read_csv("data/raw/phishing_site_urls.csv").dropna()

# Sample 50,000 valid and 50,000 phishing URLs = 1,00,000 (1 Lakh) total URLs
label_col = raw_df.columns[1]
url_col = raw_df.columns[0]
classes = raw_df[label_col].unique()

df_0 = raw_df[raw_df[label_col] == classes[0]].sample(50000, random_state=42)
df_1 = raw_df[raw_df[label_col] == classes[1]].sample(50000, random_state=42)
sample_df = pd.concat([df_0, df_1]).sample(frac=1, random_state=42).reset_index(drop=True)

print("Extracting features for 1,00,000 URLs (this takes ~1-2 minutes)...")
features_list = [extract_features(u) for u in sample_df[url_col]]
X = pd.DataFrame(features_list)
y = sample_df[label_col].apply(lambda val: 1 if str(val).lower() in ["bad", "phishing", "1"] else 0)

# 80,000 Train / 20,000 Test split
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

print(f"Training Random Forest on {len(X_train)} URLs...")
model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
model.fit(X_train, y_train)

preds = model.predict(X_test)
acc = accuracy_score(y_test, preds)
print(f"\n1 Lakh Dataset Test Accuracy (on {len(X_test)} test URLs): {acc:.4f}")
print(classification_report(y_test, preds))

os.makedirs("models", exist_ok=True)
joblib.dump(model, "models/trained_model.joblib")
metadata = {
    "version": "2.1.0-100k",
    "model_type": "RandomForestClassifier",
    "dataset_size": 100000,
    "accuracy": round(float(acc), 4),
    "feature_names": list(X.columns),
    "feature_importance": dict(zip(X.columns, [round(float(v), 4) for v in model.feature_importances_]))
}
with open("models/model_metadata.json", "w") as f:
    json.dump(metadata, f, indent=2)

print("Updated models/trained_model.joblib with 1,00,000 URL model!")
