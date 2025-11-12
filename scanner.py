import ssl
import socket
from datetime import datetime

def scan_host(domain):
    """
    Scan an HTTPS domain and return certificate status and expiry info.
    It tries verified connection first, then unverified if verification fails.
    """
    result = {}

    try:
        # --- Attempt 1: normal verified SSL connection ---
        context = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=6) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as ssock:
                cert = ssock.getpeercert()
                not_after = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
                days_left = (not_after - datetime.utcnow()).days

                if days_left < 0:
                    status = "EXPIRED"
                elif days_left <= 15:
                    status = "EXPIRING_SOON"
                else:
                    status = "VALID"

                result.update({
                    "status": status,
                    "not_after": not_after,
                    "days_to_expiry": days_left
                })
                print(f"[DEBUG] Verified scan OK: {domain} → {status}")
                return result

    except ssl.SSLError as e:
        print(f"[SSL VERIFY ERROR] {domain}: {e}")

        # --- Attempt 2: unverified SSL connection to read expiry anyway ---
        try:
            unverified_context = ssl._create_unverified_context()
            with socket.create_connection((domain, 443), timeout=6) as sock:
                with unverified_context.wrap_socket(sock, server_hostname=domain) as ssock:
                    cert = ssock.getpeercert()
                    not_after = datetime.strptime(cert['notAfter'], "%b %d %H:%M:%S %Y %Z")
                    days_left = (not_after - datetime.utcnow()).days

                    if days_left < 0:
                        status = "EXPIRED"
                    elif days_left <= 15:
                        status = "EXPIRING_SOON"
                    else:
                        status = "INVALID_CHAIN"

                    result.update({
                        "status": status,
                        "not_after": not_after,
                        "days_to_expiry": days_left,
                        "error": str(e)
                    })
                    print(f"[DEBUG] Unverified scan OK: {domain} → {status}")
                    return result

        except Exception as inner_e:
            print(f"[SSL SECONDARY ERROR] {domain}: {inner_e}")
            return {"status": "MISCONFIGURED", "error": str(inner_e)}

    except socket.gaierror as e:
        print(f"[DNS ERROR] {domain}: {e}")
        return {"status": "UNREACHABLE", "error": str(e)}

    except socket.timeout:
        print(f"[TIMEOUT] {domain}: Connection timed out")
        return {"status": "UNREACHABLE", "error": "Connection timed out"}

    except Exception as e:
        print(f"[GENERAL ERROR] {domain}: {e}")
        return {"status": "UNKNOWN", "error": str(e)}
