import os, json, joblib
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

print("Loading dataset...")
df = pd.read_csv("data/processed/processed_url_features.csv")
X = df.drop(columns=["target_label"])
y = df["target_label"]

X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

print(f"Training Random Forest on {len(X_train)} samples...")
model = RandomForestClassifier(n_estimators=100, random_state=42, n_jobs=-1)
model.fit(X_train, y_train)

preds = model.predict(X_test)
acc = accuracy_score(y_test, preds)
print(f"\nModel Accuracy: {acc:.4f}")
print(classification_report(y_test, preds))

os.makedirs("models", exist_ok=True)
joblib.dump(model, "models/trained_model.joblib")

importances = dict(zip(X.columns, [round(float(val), 4) for val in model.feature_importances_]))
metadata = {
    "version": "2.0.0",
    "model_type": "RandomForestClassifier",
    "accuracy": round(float(acc), 4),
    "feature_names": list(X.columns),
    "feature_importance": importances
}
with open("models/model_metadata.json", "w") as f:
    json.dump(metadata, f, indent=2)

print("Saved models/trained_model.joblib and models/model_metadata.json successfully!")
