from urllib.parse import urlparse


def extract_features(url):
    parsed = urlparse(url)

    features = {
        "url_length": len(url),
        "has_https": parsed.scheme == "https",
        "num_dots": url.count("."),
        "num_hyphens": url.count("-"),
        "num_digits": sum(c.isdigit() for c in url),
        "has_at_symbol": "@" in url,
        "has_ip_address": any(part.isdigit() for part in parsed.netloc.split(".")),
    }

    return features