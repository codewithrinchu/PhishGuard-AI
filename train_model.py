import pandas as pd
import os
import joblib

from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score

print("Loading dataset...")

# Load dataset
df = pd.read_csv("dataset/malicious_phish.csv")

print("Dataset loaded successfully!")
print(df.head())

# Keep only required columns
df = df[["url", "type"]]

# Convert labels into phishing / safe
df["type"] = df["type"].replace({
    "benign": "safe",
    "phishing": "phishing",
    "defacement": "phishing",
    "malware": "phishing"
})

# Remove missing values
df = df.dropna()
df = df.sample(n=50000, random_state=42)
print("Preparing data...")

X = df["url"]
y = df["type"]

# Split data
X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42
)

print("Training model...")

# AI Pipeline
model = Pipeline([
    (
        "vectorizer",
        TfidfVectorizer(
            analyzer="char",
            ngram_range=(3, 5)
        )
    ),
    (
        "classifier",
        LogisticRegression(
            max_iter=1000,
            random_state=42
        )
    )
])

# Train
model.fit(X_train, y_train)

print("Training completed!")

# Test
predictions = model.predict(X_test)

accuracy = accuracy_score(y_test, predictions)

print(f"Model Accuracy: {accuracy * 100:.2f}%")

# Save model
os.makedirs("models", exist_ok=True)

joblib.dump(model, "models/phishing_model.pkl")

print("Model saved successfully!")
print("Location: models/phishing_model.pkl")