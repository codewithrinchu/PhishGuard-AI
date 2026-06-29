import csv
import os
from datetime import datetime

LOG_FILE = "scan_history.csv"

def log_scan(url, prediction, risk_score):
    file_exists = os.path.exists(LOG_FILE)

    with open(LOG_FILE, "a", newline="") as file:
        writer = csv.writer(file)

        if not file_exists:
            writer.writerow([
                "Timestamp",
                "URL",
                "Prediction",
                "Risk Score"
            ])

        writer.writerow([
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            url,
            prediction,
            risk_score
        ])