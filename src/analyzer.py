
from features import SUSPICIOUS_WORDS, extract_features


def analyze_url(url):
    try:
        features = extract_features(url)
        # Startvärde för länkens riskpoäng
        risk_score = 0

        # Lista som samlar förklaringar till misstänkta egenskaper
        findings = []

        #Regel för HTTP: Om URL:en använder HTTP istället för HTTPS, öka riskpoängen och lägg till en förklaring.
        if features["is_http"]:
            risk_score += 5
            findings.append("URL uses HTTP instead of HTTPS.")

        # Regel för underdomäner: Om URL:en har 2 eller fler underdomäner, öka riskpoängen och lägg till en förklaring.
        if features["subdomain_count"] >= 2:
            risk_score += 5
            findings.append("URL has 2 or more subdomains.")

        # Regel för punycode: Om URL:en innehåller Punycode, öka riskpoängen och lägg till en förklaring.
        if features["has_punycode"]:
            risk_score += 10
            findings.append("URL contains Punycode.")

        # Regel för misstänkta ord: Om URL:en innehåller misstänkta ord, öka riskpoängen och lägg till en förklaring.
        for word in SUSPICIOUS_WORDS:
            if word in url.lower():
                risk_score += 10
                findings.append(f"URL contains suspicious word: {word}.")

        
        return {
            "risk_score": risk_score,
            "findings": findings
        }

    except Exception as error:
        print(f"Error analyzing URL: {error}")
        return {
            "risk_score": 0,
            "findings": []
        }




#print(analyze_url("http://login.secure.account.verify-example.com"))




print(f"Risk Score: {analyze_url('http://login.secure.account.verify-example.com')['risk_score']}")