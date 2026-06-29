import ssl
import socket
from urllib.parse import urlparse


def check_ssl(url):
    try:

        hostname = urlparse(url).hostname

        if hostname is None:
            return False, "Invalid URL"

        context = ssl.create_default_context()

        with socket.create_connection((hostname, 443), timeout=5) as sock:

            with context.wrap_socket(sock, server_hostname=hostname):
                pass

        return True, "Valid SSL Certificate"

    except Exception:
        return False, "SSL Certificate Missing or Invalid"