# app/utils.py
import os
import smtplib
from email.message import EmailMessage
from urllib.parse import urlencode
from dotenv import load_dotenv
from .email_templates import VERIFY_TEMPLATE, RESET_TEMPLATE

load_dotenv()

SMTP_HOST = os.getenv("SMTP_HOST")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USERNAME = os.getenv("SMTP_USERNAME")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD")
SMTP_FROM = os.getenv("SMTP_FROM", "no-reply@example.com")
FRONTEND_URL = os.getenv("FRONTEND_URL", "http://localhost:3000")
BACKEND_BASE_URL = os.getenv("BACKEND_BASE_URL", "http://localhost:8000")

def send_email(to_email: str, subject: str, html_body: str):
    msg = EmailMessage()
    msg["Subject"] = subject
    msg["From"] = SMTP_FROM
    msg["To"] = to_email
    msg.set_content(html_body, subtype="html")
    # For demo, synchronous. In production use async tasks (Celery/RQ) or email provider API.
    with smtplib.SMTP(SMTP_HOST, SMTP_PORT) as server:
        server.starttls()
        if SMTP_USERNAME:
            server.login(SMTP_USERNAME, SMTP_PASSWORD)
        server.send_message(msg)

def build_verify_link(token: str):
    return f"{BACKEND_BASE_URL}/verify-email?token={token}"

def build_reset_link(token: str):
    return f"{FRONTEND_URL}/reset-password?token={token}"   # frontend handles form then posts to backend
