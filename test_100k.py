import sys, json, joblib
import pandas as pd
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

sys.path.append("backend")
import app.services.feature_extractor as fe

# Automatically grab the feature extraction function
extract_fn = getattr(fe, "extract_features", None) or getattr(fe, "extract_url_features", None)

print("1. Loading your already-trained model...")
model = joblib.load("models/trained_model.joblib")
with open("models/model_metadata.json") as f:
    feature_names = json.load(f)["feature_names"]

print("2. Loading 1,00,000 URLs from data/raw/phishing_site_urls.csv...")
raw_df = pd.read_csv("data/raw/phishing_site_urls.csv").dropna()
url_col, label_col = raw_df.columns[0], raw_df.columns[1]

# Standardize labels: 1 = Phishing, 0 = Valid
raw_df["y_true"] = raw_df[label_col].apply(lambda v: 1 if str(v).strip().lower() in ["bad", "phishing", "1"] else 0)

# Balanced sample of 50,000 Valid + 50,000 Phishing = 1,00,000 URLs
df_valid = raw_df[raw_df["y_true"] == 0].sample(50000, random_state=42)
df_phish = raw_df[raw_df["y_true"] == 1].sample(50000, random_state=42)
test_df = pd.concat([df_valid, df_phish]).sample(frac=1, random_state=42).reset_index(drop=True)

print("3. Extracting features for all 1,00,000 URLs (takes ~1-2 minutes)...")
rows = [extract_fn(u) for u in test_df[url_col]]
X_100k = pd.DataFrame(rows)[feature_names]
y_true = test_df["y_true"]

print("4. Running predictions on all 1,00,000 URLs...")
y_pred = model.predict(X_100k)
probs = model.predict_proba(X_100k)[:, 1]

# Risk tier breakdown
safe_count = int((probs < 0.30).sum())
unsafe_count = int(((probs >= 0.30) & (probs <= 0.70)).sum())
phish_count = int((probs > 0.70).sum())

print("\n================ 1,00,000 URL TEST RESULTS ================")
print(f"Total URLs Tested      : {len(test_df):,}")
print(f"Overall Accuracy       : {accuracy_score(y_true, y_pred)*100:.2f}%")
print("\n--- Risk Tier Breakdown (by Probability Threshold) ---")
print(f"Safe (< 30%)           : {safe_count:,} URLs")
print(f"Suspicious/Unsafe      : {unsafe_count:,} URLs")
print(f"Phishing (> 70%)       : {phish_count:,} URLs")
print("\n--- Classification Report ---")
print(classification_report(y_true, y_pred, target_names=["Valid (0)", "Phishing (1)"]))
