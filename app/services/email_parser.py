# app/services/email_parser.py

import email
from email import policy
from email.parser import BytesParser, Parser

def parse_email(raw_eml: str) -> dict:
    """
    Takes raw .eml text (as a string) and extracts the useful pieces:
    sender, subject, body, and the chain of servers it passed through.
    """
    # Parse the raw text into a structured email object
    msg = Parser(policy=policy.default).parsestr(raw_eml)

    # --- Basic header fields ---
    from_addr = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    return_path = msg.get("Return-Path", "")
    subject = msg.get("Subject", "")
    message_id = msg.get("Message-ID", "")
    date = msg.get("Date", "")

    # --- Extract sender's domain from the From address ---
    sender_domain = ""
    if "@" in from_addr:
        sender_domain = from_addr.split("@")[-1].strip(">").strip()

    # --- Body text (handles both plain text and multipart emails) ---
    body = ""
    if msg.is_multipart():
        for part in msg.walk():
            content_type = part.get_content_type()
            if content_type == "text/plain":
                try:
                    body += part.get_content()
                except Exception:
                    pass
    else:
        try:
            body = msg.get_content()
        except Exception:
            body = str(msg.get_payload())

    # --- Received chain: every hop the email passed through ---
    # There can be multiple "Received:" headers, oldest at the bottom
    received_headers = msg.get_all("Received", [])

    # --- Any URLs found in the body (basic extraction, refine later) ---
    import re
    urls = re.findall(r'https?://[^\s<>"]+', body)

    return {
        "from": from_addr,
        "sender_domain": sender_domain,
        "reply_to": reply_to,
        "return_path": return_path,
        "subject": subject,
        "message_id": message_id,
        "date": date,
        "body": body,
        "received_chain": received_headers,
        "urls": urls,
    }