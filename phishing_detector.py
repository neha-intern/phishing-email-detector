import re

PHISHING_KEYWORDS = [
    "urgent",
    "verify your account",
    "password expired",
    "login immediately",
    "bank account",
    "click here",
    "suspended",
    "unusual activity",
    "confirm identity"
]


def check_email(email_text):
    score = 0
    matched_keywords = []

    email_text_lower = email_text.lower()

    # keyword detection
    for keyword in PHISHING_KEYWORDS:
        if keyword in email_text_lower:
            score += 1
            matched_keywords.append(keyword)

    # suspicious links detection
    links = re.findall(r"http[s]?://\S+", email_text_lower)
    if links:
        score += len(links)

    # urgency detection
    if "urgent" in email_text_lower or "immediately" in email_text_lower:
        score += 1

    # classification
    if score >= 3:
        result = "⚠️ PHISHING EMAIL DETECTED"
    else:
        result = "✅ SAFE EMAIL"

    return result, score, matched_keywords, links


def main():
    print("=== PHISHING EMAIL DETECTOR ===\n")

    print("Paste email content below (end with ENTER twice):\n")

    lines = []
    while True:
        line = input()
        if line == "":
            break
        lines.append(line)

    email_text = "\n".join(lines)

    result, score, keywords, links = check_email(email_text)

    print("\n--- ANALYSIS RESULT ---")
    print(result)
    print(f"Risk Score: {score}")

    if keywords:
        print("\nMatched Keywords:")
        for k in keywords:
            print("-", k)

    if links:
        print("\nSuspicious Links Found:")
        for l in links:
            print("-", l)


if __name__ == "__main__":
    main()