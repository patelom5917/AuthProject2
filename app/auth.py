# app/auth.py
import os
from datetime import datetime, timedelta
from jose import jwt, JWTError
from passlib.context import CryptContext
from dotenv import load_dotenv

load_dotenv()

SECRET_KEY = os.getenv("SECRET_KEY") or "dev-secret"
EMAIL_VERIFICATION_SECRET = os.getenv("EMAIL_VERIFICATION_SECRET") or "email-secret"
ACCESS_TOKEN_EXPIRE_MINUTES = int(os.getenv("ACCESS_TOKEN_EXPIRE_MINUTES", "15"))
REFRESH_TOKEN_EXPIRE_DAYS = int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "30"))

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

def hash_password(password: str) -> str:
    return pwd_context.hash(password)

def verify_password(plain: str, hashed: str) -> bool:
    return pwd_context.verify(plain, hashed)

def create_access_token(data: dict, expires_delta: timedelta = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire, "type": "access"})
    return jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")

def decode_access_token(token: str):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=["HS256"])
        return payload
    except JWTError:
        return None

def create_refresh_token_jwt(data: dict, expires_delta: timedelta = None):
    to_encode = data.copy()
    expire = datetime.utcnow() + (expires_delta or timedelta(days=REFRESH_TOKEN_EXPIRE_DAYS))
    to_encode.update({"exp": expire, "type": "refresh"})
    return jwt.encode(to_encode, SECRET_KEY, algorithm="HS256")

def create_email_verification_token(email: str, expires_minutes=60):
    expire = datetime.utcnow() + timedelta(minutes=expires_minutes)
    payload = {"sub": email, "exp": expire, "purpose": "email_verification"}
    return jwt.encode(payload, EMAIL_VERIFICATION_SECRET, algorithm="HS256")

def verify_email_verification_token(token: str):
    try:
        payload = jwt.decode(token, EMAIL_VERIFICATION_SECRET, algorithms=["HS256"])
        if payload.get("purpose") != "email_verification":
            return None
        return payload.get("sub")
    except JWTError:
        return None

def create_password_reset_token(email: str, issued_at: str, expires_minutes=30):
    expire = datetime.utcnow() + timedelta(minutes=expires_minutes)
    payload = {"sub": email, "ts": issued_at, "exp": expire, "purpose": "password_reset"}
    return jwt.encode(payload, EMAIL_VERIFICATION_SECRET, algorithm="HS256")

def verify_password_reset_token(token: str):
    try:
        payload = jwt.decode(token, EMAIL_VERIFICATION_SECRET, algorithms=["HS256"])
        if payload.get("purpose") != "password_reset":
            return None
        return payload
    except JWTError:
        return None
