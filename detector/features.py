import re
from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "verify",
    "update",
    "secure",
    "account",
    "bank",
    "paypal",
    "password",
    "confirm",
    "apple",
    "microsoft",
    "amazon"
]


def extract_features(url):

    parsed = urlparse(url)

    domain = parsed.netloc.lower()

    path = parsed.path.lower()

    full = url.lower()

    features = {}

    # URL Length
    features["url_length"] = len(url)

    # Number of dots
    features["dots"] = url.count(".")

    # Number of hyphens
    features["hyphens"] = url.count("-")

    # Number of digits
    features["digits"] = sum(c.isdigit() for c in url)

    # @ symbol
    features["has_at"] = "@" in url

    # HTTPS
    features["https"] = url.startswith("https://")

    # IP Address
    ip_regex = r"\d+\.\d+\.\d+\.\d+"

    features["ip_address"] = bool(re.search(ip_regex, domain))

    # Very long URL
    features["long_url"] = len(url) > 75

    # Suspicious keywords
    detected_keywords = []

    for word in SUSPICIOUS_KEYWORDS:
        if word in full:
            detected_keywords.append(word)

    features["keywords"] = detected_keywords

    return features