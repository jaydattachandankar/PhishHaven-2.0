import sys, os, json, joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, classification_report

sys.path.append("backend")
from app.services.feature_extractor import extract_url_features

print("1. Loading 2,00,000 URLs (1 Lakh Train + 1 Lakh Unseen Test)...")
raw_df = pd.read_csv("data/raw/phishing_site_urls.csv").dropna()
url_col, label_col = raw_df.columns[0], raw_df.columns[1]

raw_df["y"] = raw_df[label_col].apply(lambda v: 1 if str(v).strip().lower() in ["bad", "phishing", "1"] else 0)

# Sample 1,00,000 Valid + 1,00,000 Phishing = 2,00,000 URLs total
df_valid = raw_df[raw_df["y"] == 0].sample(100000, random_state=42)
df_phish = raw_df[raw_df["y"] == 1].sample(100000, random_state=42)
sample_df = pd.concat([df_valid, df_phish]).sample(frac=1, random_state=42).reset_index(drop=True)

print("2. Extracting lexical features for 2,00,000 URLs (takes ~2-3 minutes)...")
X = pd.DataFrame([extract_url_features(u) for u in sample_df[url_col]])
y = sample_df["y"]

# Split into 1,00,000 Train and 1,00,000 Unseen Test (50,000 Valid + 50,000 Phishing each)
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=100000, stratify=y, random_state=42
)

print(f"3. Training Gradient Boosting Classifier on {len(X_train):,} URLs...")
model = GradientBoostingClassifier(
    n_estimators=150,
    learning_rate=0.1,
    max_depth=5,
    random_state=42
)
model.fit(X_train, y_train)

print(f"4. Testing on {len(X_test):,} unseen URLs...")
preds = model.predict(X_test)
probs = model.predict_proba(X_test)[:, 1]
acc = accuracy_score(y_test, preds)

safe_count = int((probs < 0.30).sum())
unsafe_count = int(((probs >= 0.30) & (probs <= 0.70)).sum())
phish_count = int((probs > 0.70).sum())

print("\n================ GRADIENT BOOSTING (1 LAKH TEST) ================")
print(f"Training URLs Used     : {len(X_train):,}")
print(f"Unseen Test URLs       : {len(X_test):,}")
print(f"Test Accuracy          : {acc*100:.2f}%")
print("\n--- Risk Tier Breakdown on 1,00,000 Test URLs ---")
print(f"Safe (< 30%)           : {safe_count:,} URLs")
print(f"Suspicious/Unsafe      : {unsafe_count:,} URLs")
print(f"Phishing (> 70%)       : {phish_count:,} URLs")
print("\n--- Classification Report ---")
print(classification_report(y_test, preds, target_names=["Valid (0)", "Phishing (1)"]))

os.makedirs("models", exist_ok=True)
joblib.dump(model, "models/trained_model.joblib")

metadata = {
    "version": "2.3.0-gb-100k-test",
    "model_type": "GradientBoostingClassifier",
    "train_size": len(X_train),
    "test_size": len(X_test),
    "accuracy": round(float(acc), 4),
    "feature_names": list(X.columns),
    "feature_importance": dict(zip(X.columns, [round(float(v), 4) for v in model.feature_importances_]))
}
with open("models/model_metadata.json", "w") as f:
    json.dump(metadata, f, indent=2)

print("Saved upgraded Gradient Boosting model to models/trained_model.joblib!")
