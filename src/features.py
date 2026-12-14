
from urllib.parse import urlparse  # Analyserar och delar upp URL-adresser i olika delar.
import ipaddress  # Används för att validera och hantera IP-adresser.

SUSPICIOUS_WORDS = [ #tillfälligt test, kan ändras senare
    "login",
    "verify",
    "bankid",
    "konto",
    "password",
    "secure",
    "signin",
    "update",
    "payment"
]



def check_url_host(url):
    # Lägg till http:// om protokoll saknas så att urlparse tolkar host rätt
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed = urlparse(url)

    # .hostname hämtar värdnamnet och tar bort eventuell port och IPv6-hakparenteser
    host = parsed.hostname

    if not host:
        return False

    try:
        # Försök kontrollera om host är en giltig IP-adress
        ipaddress.ip_address(host)
        return True

    except ValueError:
        # Om kontrollen misslyckas är host inte en IP-adress
        return False


def count_subdomains(url):
    # Lägg till http:// om protokoll saknas så att urlparse tolkar host rätt
    if not url.startswith(("http://", "https://")):
        url = "http://" + url

    parsed_url = urlparse(url)
    domain = parsed_url.hostname or ""

    # Kontrollera om värdnamnet är en IP-adress
    if check_url_host(url):
        return 0

    # Om inget värdnamn finns returneras 0
    if not domain:
        return 0

    # Dela upp domänen i delar baserat på punkter
    parts = domain.split(".")

    # Räkna antalet subdomäner (alla delar utom de två sista)
    subdomain_count = max(0, len(parts) - 2)

    return subdomain_count


def extract_features(url):
    # Lägg till protokoll om det saknas för att kunna analysera URL:en korrekt
    normalized_url = url
    if not normalized_url.startswith(("http://", "https://")):
        normalized_url = "http://" + normalized_url

    parsed_url = urlparse(normalized_url)  # Använder urlparse för att analysera URL:en.

    domain = parsed_url.hostname or ""

    features = {
        "url_length": len(url),  # Längden på URL:en.
        "dot_count": url.count("."),  # Antal punkter i URL:en.
        "hyphen_count": url.count("-"),  # Antal bindestreck i URL:en.
        "at_count": url.count("@"),  # Antal "@"-tecken i URL:en.
        "is_ip": check_url_host(url),  # Kontrollerar om värdnamnet är en IP-adress.
        "subdomain_count": count_subdomains(url),  # Antal underdomäner i värdnamnet.
        "is_http": parsed_url.scheme == "http",  # Kontrollerar om URL:en använder HTTP.
        "is_https": parsed_url.scheme == "https",  # Kontrollerar om URL:en använder HTTPS.
        "has_punycode": "xn--" in domain.lower(),  # Kontrollerar om domänen innehåller Punycode (för internationella domäner).
        "has_suspicious_words": any(word in url.lower() for word in SUSPICIOUS_WORDS)  # Kontrollerar om URL:en innehåller misstänkta ord.
    }

    return features

# Testar funktionerna med olika URL:er
# 1. Vanlig HTTPS-adress
#print(extract_features("https://www.google.com"))

# 2. HTTP-adress med flera subdomäner
#print(extract_features("http://mail.shop.example.com"))

# 3. IP-adress istället för domännamn
#print(extract_features("https://192.168.1.1/login"))

# 4. URL med @, bindestreck och flera punkter
#print(extract_features("http://secure-login.example-site.com@fake.com"))

# 5. Domän med Punycode
#print(extract_features("https://xn--80ak6aa92e.com"))

