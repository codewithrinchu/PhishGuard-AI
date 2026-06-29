import joblib

# Load trained model
model = joblib.load("models/phishing_model.pkl")


def predict_url(url):
    """
    Predict URL using the trained TF-IDF model.
    Returns:
        prediction
        confidence
    """

    prediction = model.predict([url])[0]

    probabilities = model.predict_proba([url])[0]
    confidence = round(max(probabilities) * 100, 2)

    return prediction, confidence