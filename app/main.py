# app/main.py
import os
from datetime import datetime, timedelta
from fastapi import FastAPI, Depends, HTTPException, status, Request, BackgroundTasks
from fastapi.responses import RedirectResponse, JSONResponse
from sqlalchemy.orm import Session
from .database import Base, engine, get_db, SessionLocal
from .models import User, Permission, RefreshToken
from .schemas import UserCreate, UserOut, TokenResponse, LoginPayload, ResetPasswordRequest
from .auth import (
    hash_password, verify_password,
    create_access_token, create_refresh_token_jwt,
    create_email_verification_token, verify_email_verification_token,
    create_password_reset_token, verify_password_reset_token
)
from .utils import send_email, build_verify_link, build_reset_link
from .email_templates import VERIFY_TEMPLATE, RESET_TEMPLATE
from .oauth import oauth
from dotenv import load_dotenv
from jose import jwt, JWTError
import uuid
from .deps import get_current_user
from .authorization import require_min_level
from fastapi.middleware.cors import CORSMiddleware

load_dotenv()

# create DB tables
Base.metadata.create_all(bind=engine)

app = FastAPI(title="Auth Service (Permission-Level PBAC)")

# CORS (adjust origins for production)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[os.getenv("FRONTEND_URL", "http://localhost:3000")],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# --- Startup seed permissions ---
@app.on_event("startup")
def seed_permissions():
    db = SessionLocal()
    try:
        perms = [
            ("user.read", 1, "Read basic user data"),
            ("user.update", 2, "Update user data"),
            ("admin.dashboard", 5, "Access admin dashboard"),
            ("super.manage", 10, "Super admin"),
        ]
        for name, level, desc in perms:
            if not db.query(Permission).filter(Permission.name == name).first():
                db.add(Permission(name=name, level=level, description=desc))
        db.commit()
    finally:
        db.close()

# --- Register ---
@app.post("/register", response_model=UserOut)
def register(payload: UserCreate, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    existing = db.query(User).filter(User.email == payload.email).first()
    if existing:
        raise HTTPException(400, "Email already registered")
    user = User(email=payload.email, hashed_password=hash_password(payload.password), is_active=True, is_verified=False)
    db.add(user)
    db.commit()
    db.refresh(user)

    token = create_email_verification_token(user.email)
    link = build_verify_link(token)
    html = VERIFY_TEMPLATE.render(link=link)
    # send in background thread to avoid blocking
    try:
        background_tasks.add_task(send_email, user.email, "Verify your email", html)
    except Exception:
        pass

    return user

# --- Verify email ---
@app.get("/verify-email")
def verify_email(token: str, db: Session = Depends(get_db)):
    email = verify_email_verification_token(token)
    if not email:
        raise HTTPException(400, "Invalid or expired token")
    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise HTTPException(404, "User not found")
    user.is_verified = True
    db.add(user)
    db.commit()
    # redirect to frontend with success
    FE = os.getenv("FRONTEND_URL", "http://localhost:3000")
    return RedirectResponse(url=f"{FE}/email-verified?email={user.email}")

# --- Resend verification ---
@app.post("/resend-verification")
def resend_verification(email: str, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == email).first()
    if not user:
        # do not reveal existence
        return JSONResponse({"message": "If account exists, verification link will be sent"}, status_code=200)
    if user.is_verified:
        return JSONResponse({"message": "Email already verified"}, status_code=200)

    token = create_email_verification_token(user.email)
    link = build_verify_link(token)
    html = VERIFY_TEMPLATE.render(link=link)
    background_tasks.add_task(send_email, user.email, "Verify your email", html)
    return {"message": "Verification link sent if account exists"}

# --- Login ---
@app.post("/login", response_model=TokenResponse)
def login(payload: LoginPayload, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or not user.hashed_password:
        raise HTTPException(400, "Invalid credentials")

    # check lockout
    if user.locked_until and user.locked_until > datetime.utcnow():
        raise HTTPException(403, "Account locked due to repeated failed attempts. Try later.")

    if not verify_password(payload.password, user.hashed_password):
        # increment failed attempts
        from datetime import timedelta
        user.failed_login_attempts += 1
        max_tries = int(os.getenv("MAX_LOGIN_ATTEMPTS", "5"))
        if user.failed_login_attempts >= max_tries:
            lock_minutes = int(os.getenv("LOCKOUT_MINUTES", "15"))
            user.locked_until = datetime.utcnow() + timedelta(minutes=lock_minutes)
            user.failed_login_attempts = 0  # reset counter after lock
        db.add(user); db.commit()
        raise HTTPException(400, "Invalid credentials")
    # login success: reset counters
    user.failed_login_attempts = 0
    user.locked_until = None
    db.add(user); db.commit()

    if not user.is_verified:
        raise HTTPException(400, "Email not verified")

    # build token payload
    permissions = [p.name for p in user.permissions]
    permission_level = max((p.level for p in user.permissions), default=0)
    data = {"sub": str(user.id), "email": user.email, "permissions": permissions, "permission_level": permission_level}
    access_token = create_access_token(data)
    refresh_jwt = create_refresh_token_jwt({"sub": str(user.id), "email": user.email})

    # store refresh token in DB (revocable)
    rt = RefreshToken(token=refresh_jwt, user_id=user.id, expires_at=datetime.utcnow() + timedelta(days=int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "30"))))
    db.add(rt); db.commit()

    return {"access_token": access_token, "refresh_token": refresh_jwt, "permission_level": permission_level, "permissions": permissions}

# --- Refresh endpoint ---
@app.post("/refresh", response_model=TokenResponse)
def refresh(refresh_token: str, db: Session = Depends(get_db)):
    try:
        payload = jwt.decode(refresh_token, os.getenv("SECRET_KEY"), algorithms=["HS256"])
        if payload.get("type") != "refresh":
            raise HTTPException(401, "Invalid token type")
        user_id = int(payload.get("sub"))
    except Exception:
        raise HTTPException(401, "Invalid token")

    # check db token
    db_token = db.query(RefreshToken).filter(RefreshToken.token == refresh_token, RefreshToken.revoked == False).first()
    if not db_token:
        raise HTTPException(401, "Refresh token revoked or not found")

    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(404, "User not found")

    permissions = [p.name for p in user.permissions]
    permission_level = max((p.level for p in user.permissions), default=0)
    data = {"sub": str(user.id), "email": user.email, "permissions": permissions, "permission_level": permission_level}
    access_token = create_access_token(data)
    new_refresh = create_refresh_token_jwt({"sub": str(user.id), "email": user.email})

    # revoke old refresh token and store new one
    db_token.revoked = True
    db.add(db_token)
    new_db_token = RefreshToken(token=new_refresh, user_id=user.id, expires_at=datetime.utcnow() + timedelta(days=int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "30"))))
    db.add(new_db_token)
    db.commit()

    return {"access_token": access_token, "refresh_token": new_refresh, "permission_level": permission_level, "permissions": permissions}

# --- Logout (revoke refresh token) ---
@app.post("/logout")
def logout(refresh_token: str, db: Session = Depends(get_db)):
    db_token = db.query(RefreshToken).filter(RefreshToken.token == refresh_token, RefreshToken.revoked == False).first()
    if db_token:
        db_token.revoked = True
        db.add(db_token)
        db.commit()
    return {"message": "Logged out"}

# --- Password reset: request ---
@app.post("/password/forgot")
def forgot_password(email: str, background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.email == email).first()
    # Do not reveal existence
    if not user:
        return {"message": "If an account exists, a reset link will be sent"}
    # set password_reset_at timestamp to make the token single-use
    issued_at = datetime.utcnow().isoformat()
    user.password_reset_at = datetime.utcnow()
    db.add(user); db.commit()

    token = create_password_reset_token(user.email, issued_at)
    link = build_reset_link(token)
    html = RESET_TEMPLATE.render(link=link)
    background_tasks.add_task(send_email, user.email, "Password reset request", html)
    return {"message": "If an account exists, a reset link will be sent"}

# --- Password reset: perform ---
@app.post("/password/reset")
def reset_password(payload: ResetPasswordRequest, db: Session = Depends(get_db)):
    data = verify_password_reset_token(payload.token)
    if not data:
        raise HTTPException(400, "Invalid or expired token")
    email = data.get("sub")
    ts = data.get("ts")
    user = db.query(User).filter(User.email == email).first()
    if not user:
        raise HTTPException(404, "User not found")
    # verify token timestamp matches user's password_reset_at to ensure single-use
    if not user.password_reset_at or ts != user.password_reset_at.isoformat():
        raise HTTPException(400, "Invalid or already used token")
    # update password and clear timestamp
    user.hashed_password = hash_password(payload.new_password)
    user.password_reset_at = None
    db.add(user); db.commit()
    return {"message": "Password reset successful"}

# --- Google OAuth login endpoints ---
@app.get("/auth/google/login")
async def google_login(request: Request):
    redirect_uri = os.getenv("GOOGLE_REDIRECT_URI", "http://localhost:8000/auth/google/callback")
    return await oauth.google.authorize_redirect(request, redirect_uri)

@app.get("/auth/google/callback")
async def google_callback(request: Request, db: Session = Depends(get_db)):
    token = await oauth.google.authorize_access_token(request)
    userinfo = await oauth.google.parse_id_token(request, token)
    if not userinfo or not userinfo.get("email"):
        raise HTTPException(400, "Google account did not provide email")
    email = userinfo["email"]
    sub = userinfo.get("sub")
    name = userinfo.get("name")
    email_verified = userinfo.get("email_verified", False)

    user = db.query(User).filter(User.email == email).first()
    if not user:
        user = User(email=email, full_name=name, is_verified=bool(email_verified), hashed_password=None)
        db.add(user); db.commit(); db.refresh(user)
    else:
        # optionally update verification if Google says it's verified
        if email_verified and not user.is_verified:
            user.is_verified = True
            db.add(user); db.commit()

    permissions = [p.name for p in user.permissions]
    permission_level = max((p.level for p in user.permissions), default=0)
    data = {"sub": str(user.id), "email": user.email, "permissions": permissions, "permission_level": permission_level}
    access_token = create_access_token(data)
    refresh_jwt = create_refresh_token_jwt({"sub": str(user.id), "email": user.email})

    # store refresh token
    rt = RefreshToken(token=refresh_jwt, user_id=user.id, expires_at=datetime.utcnow() + timedelta(days=int(os.getenv("REFRESH_TOKEN_EXPIRE_DAYS", "30"))))
    db.add(rt); db.commit()

    FE = os.getenv("FRONTEND_URL", "http://localhost:3000")
    # send tokens via redirect fragment (frontend should read fragment and exchange securely)
    redirect_url = f"{FE}/oauth-callback#access_token={access_token}&refresh_token={refresh_jwt}"
    return RedirectResponse(url=redirect_url)

# --- Protected examples ---
@app.get("/me", response_model=UserOut)
def read_current_user(user: User = Depends(get_current_user)):
    return user

@app.get("/admin", dependencies=[Depends(require_min_level(5))])
def admin_area():
    return {"message": "Admin area"}

@app.get("/basic", dependencies=[Depends(require_min_level(1))])
def basic_area():
    return {"message": "Basic area"}
