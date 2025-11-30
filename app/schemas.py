# app/schemas.py
from pydantic import BaseModel, EmailStr, constr
from typing import Optional, List

class UserCreate(BaseModel):
    email: EmailStr
    password: constr(min_length=8)

class UserOut(BaseModel):
    id: int
    email: EmailStr
    is_active: bool
    is_verified: bool
    full_name: Optional[str]

    class Config:
        orm_mode = True

class LoginPayload(BaseModel):
    email: EmailStr
    password: str

class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    permission_level: int = 0
    permissions: List[str] = []

class ResetPasswordRequest(BaseModel):
    token: str
    new_password: constr(min_length=8)
