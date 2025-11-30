# app/authorization.py
from fastapi import Depends, HTTPException, status
from .deps import get_current_user
from .models import User

def get_user_max_level(user: User):
    return max((p.level for p in user.permissions), default=0)

def require_min_level(level: int):
    def wrapper(user: User = Depends(get_current_user)):
        user_level = get_user_max_level(user)
        if user_level < level:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Requires permission level {level}, your level: {user_level}"
            )
        return user
    return wrapper

def require_permissions(*perm_names: str):
    def wrapper(user: User = Depends(get_current_user)):
        user_perms = {p.name for p in user.permissions}
        missing = [p for p in perm_names if p not in user_perms]
        if missing:
            raise HTTPException(status_code=403, detail=f"Missing permissions: {missing}")
        return user
    return wrapper
