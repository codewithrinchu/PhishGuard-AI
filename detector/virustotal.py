import os
import requests
from dotenv import load_dotenv

load_dotenv()

API_KEY = os.getenv("VT_API_KEY")


def check_url_virustotal(url):

    if not API_KEY:
        return {
            "success": False,
            "message": "VirusTotal API key not found."
        }

    headers = {
        "x-apikey": API_KEY
    }

    try:
        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data={"url": url}
        )

        if response.status_code != 200:
            return {
                "success": False,
                "message": "Failed to submit URL."
            }

        analysis_id = response.json()["data"]["id"]

        analysis = requests.get(
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}",
            headers=headers
        )

        stats = analysis.json()["data"]["attributes"]["stats"]

        return {
            "success": True,
            "malicious": stats["malicious"],
            "suspicious": stats["suspicious"],
            "harmless": stats["harmless"],
            "undetected": stats["undetected"]
        }

    except Exception as e:

        return {
            "success": False,
            "message": str(e)
        }