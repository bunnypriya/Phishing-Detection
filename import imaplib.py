FEATURE_COLUMNS = [
    'subject_len',
    'body_len',
    'has_link',
    'has_attachment',
    'spoofed_login',
    'sender_suspicious',
    'subject_suspicious',
    'keyword_score'
]

import imaplib
import email
from email.header import decode_header
from bs4 import BeautifulSoup
import pandas as pd
import re
from sklearn.ensemble import RandomForestClassifier

# === LOGIN INFO ===
import os

EMAIL = os.getenv("EMAIL")
PASSWORD = os.getenv("EMAIL_PASSWORD")


# === Step 1: Connect to Gmail ===
def connect_to_email():
    imap = imaplib.IMAP4_SSL("imap.gmail.com")
    imap.login(EMAIL, PASSWORD)
    imap.select("inbox")
    return imap

# === Step 2: Extract features from email content ===
def extract_features(subject, sender, body):
    return {
        'subject_len': len(subject),
        'body_len': len(body),
        'has_link': 1 if re.search(r'https?://', body) else 0,
        'has_attachment': 1 if any(ext in body.lower() for ext in ['.exe', '.zip', '.html', '.pdf']) else 0,
        'spoofed_login': 1 if re.search(r'login|verify|password|account|HR|urgent', body, re.IGNORECASE) else 0,
        'sender_suspicious': 1 if any(k in sender.lower() for k in ['hr@', 'it@', 'support@', 'security@']) else 0,
        'subject_suspicious': 1 if any(k in subject.lower() for k in ['reset', 'urgent', 'security alert', 'review']) else 0,
        'keyword_score': sum(1 for k in ['verify', 'login', 'update', 'action required', 'secure'] if k in body.lower())
    }

# === Step 3: Dummy training model ===
def train_model():
    data = [
        {'subject_len': 20, 'body_len': 300, 'has_link': 1, 'has_attachment': 1,
         'spoofed_login': 1, 'sender_suspicious': 1, 'subject_suspicious': 1, 'keyword_score': 3, 'label': 1},
        {'subject_len': 10, 'body_len': 100, 'has_link': 0, 'has_attachment': 0,
         'spoofed_login': 0, 'sender_suspicious': 0, 'subject_suspicious': 0, 'keyword_score': 0, 'label': 0},
        {'subject_len': 30, 'body_len': 200, 'has_link': 1, 'has_attachment': 0,
         'spoofed_login': 1, 'sender_suspicious': 1, 'subject_suspicious': 1, 'keyword_score': 2, 'label': 1},
        {'subject_len': 50, 'body_len': 150, 'has_link': 0, 'has_attachment': 0,
         'spoofed_login': 0, 'sender_suspicious': 0, 'subject_suspicious': 0, 'keyword_score': 1, 'label': 0},
    ]
    df = pd.DataFrame(data)
    X = df[FEATURE_COLUMNS]  # <- Enforces consistent order
    y = df["label"]
    clf = RandomForestClassifier()
    clf.fit(X, y)
    return clf

# === Step 4: Simulated Forensic Analysis ===
def run_forensics(subject, body):
    findings = []
    if re.search(r'https?://[^ ]+login', body):
        findings.append("Fake login URL detected")
    if any(ext in body.lower() for ext in [".exe", ".zip", ".html"]):
        findings.append("Suspicious attachment signature")
    if "verify your identity" in body.lower() or "password expires" in body.lower():
        findings.append("PhishMe-style password bait detected")
    if re.search(r'from:\s+hr@|it@|security@', body.lower()):
        findings.append("Spoofed internal department email")
    return findings

# === Step 5: Run Pipeline ===
def run_detection():
    model = train_model()
    imap = connect_to_email()
    status, messages = imap.search(None, 'UNSEEN')
    email_ids = messages[0].split()

    if not email_ids:
        print("📭 No new unread emails.")
        return

    for uid in email_ids[-5:]:  # Check last 5 unread emails
        res, msg_data = imap.fetch(uid, "(RFC822)")
        msg = email.message_from_bytes(msg_data[0][1])

        subject = decode_header(msg["Subject"])[0][0]
        if isinstance(subject, bytes):
            subject = subject.decode(errors="ignore")
        sender = msg.get("From")

        # Get email body
        body = ""
        if msg.is_multipart():
            for part in msg.walk():
                if part.get_content_type() == "text/plain":
                    body = part.get_payload(decode=True).decode(errors="ignore")
                    break
        else:
            body = msg.get_payload(decode=True).decode(errors="ignore")

        # Extract features and predict
        features = extract_features(subject, sender, body)
        trusted_senders = ["@accounts.google.com", "@google.com", "@yourbank.com"]
        if any(sender.endswith(t) for t in trusted_senders):
            prediction = 0
        else:
            X_test = pd.DataFrame([features])[FEATURE_COLUMNS]
            prediction = model.predict(X_test)[0]

        forensic_findings = run_forensics(subject, body)

        # Print result
        print("\n--- Email Analyzed ---")
        print(f"From: {sender}")
        print(f"Subject: {subject}")
        print(f"Prediction: {'⚠️ PHISHING' if prediction == 1 else '✅ SAFE'}")

        if forensic_findings:
            print("Forensics:")
            for f in forensic_findings:
                print(f"  - {f}")
        else:
            print("No forensic red flags.")

    imap.logout()

# === Run the full system ===
run_detection()

