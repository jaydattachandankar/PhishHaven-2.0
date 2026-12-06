import sys, os, joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, classification_report

sys.path.append("backend")
from app.services.feature_extractor import extract_url_features

print("1. Loading 2,00,000 URLs (1 Lakh Train + 1 Lakh Unseen Test)...")
raw_df = pd.read_csv("data/raw/phishing_site_urls.csv").dropna()
url_col, label_col = raw_df.columns[0], raw_df.columns[1]

raw_df["y"] = raw_df[label_col].apply(lambda v: 1 if str(v).strip().lower() in ["bad", "phishing", "1"] else 0)

# Balanced sample: 1,00,000 Valid + 1,00,000 Phishing = 2,00,000 URLs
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

print(f"3. Training Logistic Regression on {len(X_train):,} URLs...")
model = make_pipeline(
    StandardScaler(),
    LogisticRegression(max_iter=1000, random_state=42)
)
model.fit(X_train, y_train)

print(f"4. Testing on {len(X_test):,} unseen URLs...")
preds = model.predict(X_test)
probs = model.predict_proba(X_test)[:, 1]
acc = accuracy_score(y_test, preds)

safe_count = int((probs < 0.30).sum())
unsafe_count = int(((probs >= 0.30) & (probs <= 0.70)).sum())
phish_count = int((probs > 0.70).sum())

print("\n================ LOGISTIC REGRESSION (1 LAKH TEST) ================")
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
joblib.dump(model, "models/logistic_model.joblib")
print("Saved Logistic Regression model to models/logistic_model.joblib!")
