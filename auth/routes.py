"""
Auth Router — Registration, OTP, Login, Admin Panel
"""
from datetime import datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Form, Cookie
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from auth.database import get_db
from auth.models import User, UserStatus, SubscriptionType, PLAN_CDR_LIMIT
from auth.utils import (
    hash_password, verify_password,
    validate_password_strength,
    generate_otp, otp_expiry,
    create_access_token, decode_token,
    send_registration_otp, send_login_otp,
    send_approval_email, send_rejection_email,
)

router = APIRouter()
templates = Jinja2Templates(directory="templates")

import os
ADMIN_SECRET = os.getenv("ADMIN_SECRET", "admin-secret-2025")


def _now():
    """Naive UTC — consistent with SQLite datetime storage."""
    return datetime.utcnow()


# ── Auth dependency ───────────────────────────────────────────────────────────
class NotAuthenticatedException(Exception):
    pass


def get_current_user(
    request: Request,
    access_token: Annotated[str | None, Cookie()] = None,
    db: Session = Depends(get_db),
) -> User:
    if not access_token:
        raise NotAuthenticatedException()
    payload = decode_token(access_token)
    if not payload:
        raise NotAuthenticatedException()
    user = db.query(User).filter(User.id == int(payload.get("sub", 0))).first()
    if not user:
        raise NotAuthenticatedException()
    if user.status != UserStatus.ACTIVE:
        raise NotAuthenticatedException()
    if user.subscription_end and user.subscription_end < _now():
        user.status = UserStatus.EXPIRED
        db.commit()
        raise NotAuthenticatedException()
    return user


# ═══════════════════════════════════════════════════════════════════
# REGISTRATION
# ═══════════════════════════════════════════════════════════════════

@router.get("/register", response_class=HTMLResponse)
def register_page(request: Request):
    return templates.TemplateResponse("register.html", {"request": request})


@router.post("/register")
def register(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    confirm_password: str = Form(...),
    transaction_id: str = Form(...),
    subscription_type: str = Form(...),
    db: Session = Depends(get_db),
):
    errors = []
    if password != confirm_password:
        errors.append("Passwords do not match.")
    else:
        errors.extend(validate_password_strength(password))
    if subscription_type not in ("1_month","6_months", "1_year"):
        errors.append("Invalid subscription type.")
    if db.query(User).filter(User.email == email.lower()).first():
        errors.append("Email already registered.")
    if db.query(User).filter(User.username == username).first():
        errors.append("Username already taken.")

    if errors:
        return templates.TemplateResponse(
            "register.html",
            {"request": request, "errors": errors,
             "form": {"username": username, "email": email, "transaction_id": transaction_id}},
            status_code=422,
        )

    otp = generate_otp()
    user = User(
        username=username,
        email=email.lower(),
        hashed_password=hash_password(password),
        transaction_id=transaction_id.strip(),
        subscription_type=SubscriptionType(subscription_type),
        cdr_limit=PLAN_CDR_LIMIT.get(subscription_type, None),   # 100 for 1_month, None for others
        status=UserStatus.PENDING_EMAIL,
        email_otp=otp,
        email_otp_expires=otp_expiry(),
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    send_registration_otp(user.email, user.username, otp)
    return RedirectResponse(f"/auth/verify-email?user_id={user.id}", status_code=303)


# ═══════════════════════════════════════════════════════════════════
# EMAIL OTP VERIFICATION
# ═══════════════════════════════════════════════════════════════════

@router.get("/verify-email", response_class=HTMLResponse)
def verify_email_page(request: Request, user_id: int):
    return templates.TemplateResponse(
        "verify_email.html", {"request": request, "user_id": user_id}
    )


@router.post("/verify-email")
def verify_email(
    request: Request,
    user_id: int = Form(...),
    otp: str = Form(...),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return templates.TemplateResponse(
            "verify_email.html",
            {"request": request, "user_id": user_id, "error": "User not found."},
            status_code=404,
        )

    if user.email_verified:
        return RedirectResponse(f"/auth/pending-approval?user_id={user.id}", status_code=303)

    now = _now()
    if not user.email_otp or user.email_otp != otp.strip():
        return templates.TemplateResponse(
            "verify_email.html",
            {"request": request, "user_id": user_id, "error": "Invalid OTP. Please try again."},
            status_code=422,
        )
    if user.email_otp_expires and user.email_otp_expires < now:
        return templates.TemplateResponse(
            "verify_email.html",
            {"request": request, "user_id": user_id, "error": "OTP expired. Please request a new code."},
            status_code=422,
        )

    user.email_verified = True
    user.email_otp = None
    user.email_otp_expires = None
    user.status = UserStatus.PENDING_PAYMENT
    db.commit()
    return RedirectResponse(f"/auth/pending-approval?user_id={user.id}", status_code=303)


@router.post("/resend-registration-otp")
def resend_registration_otp(user_id: int = Form(...), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user or user.email_verified:
        raise HTTPException(400, "Cannot resend OTP.")
    otp = generate_otp()
    user.email_otp = otp
    user.email_otp_expires = otp_expiry()
    db.commit()
    send_registration_otp(user.email, user.username, otp)
    return {"status": "sent"}


# ═══════════════════════════════════════════════════════════════════
# PENDING APPROVAL
# ═══════════════════════════════════════════════════════════════════

@router.get("/pending-approval", response_class=HTMLResponse)
def pending_approval(request: Request, user_id: int = 0):
    return templates.TemplateResponse(
        "pending_approval.html", {"request": request, "user_id": user_id}
    )


@router.get("/check-status/{user_id}")
def check_status(user_id: int, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        return {"status": "not_found"}
    return {"status": user.status.value}


# ═══════════════════════════════════════════════════════════════════
# LOGIN
# ═══════════════════════════════════════════════════════════════════

@router.get("/login", response_class=HTMLResponse)
def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})


@router.post("/login")
def login(
    request: Request,
    email: str = Form(...),
    password: str = Form(...),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.email == email.lower()).first()
    if not user or not verify_password(password, user.hashed_password):
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "Invalid email or password."},
            status_code=401,
        )

    status_errors = {
        UserStatus.PENDING_EMAIL:   "Please verify your email first.",
        UserStatus.PENDING_PAYMENT: "Your account is pending admin approval. Please wait.",
        UserStatus.REJECTED:        "Your registration was not approved. Contact admin.",
        UserStatus.EXPIRED:         "Your subscription has expired. Please renew.",
    }
    if user.status in status_errors:
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": status_errors[user.status]},
            status_code=403,
        )
    if user.status != UserStatus.ACTIVE:
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "Account not active."},
            status_code=403,
        )
    if user.subscription_end and user.subscription_end < _now():
        user.status = UserStatus.EXPIRED
        db.commit()
        return templates.TemplateResponse(
            "login.html",
            {"request": request, "error": "Your subscription has expired. Please renew."},
            status_code=403,
        )

    otp = generate_otp()
    user.login_otp = otp
    user.login_otp_expires = otp_expiry()
    db.commit()
    send_login_otp(user.email, user.username, otp)
    return RedirectResponse(f"/auth/login-otp?user_id={user.id}", status_code=303)


# ═══════════════════════════════════════════════════════════════════
# LOGIN OTP
# ═══════════════════════════════════════════════════════════════════

@router.get("/login-otp", response_class=HTMLResponse)
def login_otp_page(request: Request, user_id: int):
    return templates.TemplateResponse(
        "login_otp.html", {"request": request, "user_id": user_id}
    )


@router.post("/login-otp")
def login_otp(
    request: Request,
    user_id: int = Form(...),
    otp: str = Form(...),
    db: Session = Depends(get_db),
):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(404, "User not found")

    now = _now()
    if not user.login_otp or user.login_otp != otp.strip():
        return templates.TemplateResponse(
            "login_otp.html",
            {"request": request, "user_id": user_id, "error": "Invalid OTP. Please try again."},
            status_code=422,
        )
    if user.login_otp_expires and user.login_otp_expires < now:
        return templates.TemplateResponse(
            "login_otp.html",
            {"request": request, "user_id": user_id, "error": "OTP expired. Please login again."},
            status_code=422,
        )

    user.login_otp = None
    user.login_otp_expires = None
    db.commit()

    token = create_access_token({"sub": user.id, "username": user.username})
    response = RedirectResponse("/upload", status_code=303)
    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        samesite="lax",
        max_age=86400,
        path="/",
    )
    return response


@router.post("/resend-login-otp")
def resend_login_otp(user_id: int = Form(...), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user or user.status != UserStatus.ACTIVE:
        raise HTTPException(400, "Cannot resend OTP.")
    otp = generate_otp()
    user.login_otp = otp
    user.login_otp_expires = otp_expiry()
    db.commit()
    send_login_otp(user.email, user.username, otp)
    return {"status": "sent"}


# ═══════════════════════════════════════════════════════════════════
# LOGOUT
# ═══════════════════════════════════════════════════════════════════

@router.get("/logout")
def logout():
    response = RedirectResponse("/auth/login", status_code=303)
    response.delete_cookie("access_token", path="/")
    return response


# ═══════════════════════════════════════════════════════════════════
# ADMIN PANEL
# ═══════════════════════════════════════════════════════════════════

@router.get("/admin/login", response_class=HTMLResponse)
def admin_login_page(request: Request):
    return templates.TemplateResponse("admin_login.html", {"request": request})


@router.post("/admin/login")
def admin_login(request: Request, secret: str = Form(...)):
    if secret != ADMIN_SECRET:
        return templates.TemplateResponse(
            "admin_login.html",
            {"request": request, "error": "Invalid admin secret key."},
            status_code=403
        )
    response = RedirectResponse("/auth/admin/pending", status_code=303)
    response.set_cookie("admin_key", ADMIN_SECRET, httponly=True, samesite="lax", max_age=3600, path="/")
    return response


@router.get("/admin/pending", response_class=HTMLResponse)
def admin_pending(
    request: Request,
    admin_key: Annotated[str | None, Cookie()] = None,
    db: Session = Depends(get_db),
):
    if admin_key != ADMIN_SECRET:
        return RedirectResponse("/auth/admin/login", status_code=303)
    pending   = db.query(User).filter(User.status == UserStatus.PENDING_PAYMENT).all()
    all_users = db.query(User).filter(User.status != UserStatus.PENDING_EMAIL).all()
    return templates.TemplateResponse(
        "admin_panel.html",
        {"request": request, "pending": pending, "all_users": all_users},
    )


@router.post("/admin/approve/{user_id}")
def admin_approve(
    user_id: int,
    admin_key: Annotated[str | None, Cookie()] = None,
    db: Session = Depends(get_db),
):
    if admin_key != ADMIN_SECRET:
        raise HTTPException(status_code=403)
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404)

    now = _now()
    
    # Set days based on subscription type
    if user.subscription_type == SubscriptionType.ONE_MONTH:
        days = 30
        label = "1-Month"
    elif user.subscription_type == SubscriptionType.SIX_MONTHS:
        days = 183
        label = "6-Month"
    else:  # ONE_YEAR
        days = 365
        label = "1-Year"

    user.status = UserStatus.ACTIVE
    user.subscription_start = now
    user.subscription_end = now + timedelta(days=days)
    user.approved_at = now
    db.commit()
    send_approval_email(user.email, user.username, label)
    return RedirectResponse("/auth/admin/pending", status_code=303)


@router.post("/admin/reject/{user_id}")
def admin_reject(
    user_id: int,
    admin_key: Annotated[str | None, Cookie()] = None,
    db: Session = Depends(get_db),
):
    if admin_key != ADMIN_SECRET:
        raise HTTPException(status_code=403)
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404)
    user.status = UserStatus.REJECTED
    db.commit()
    send_rejection_email(user.email, user.username)
    return RedirectResponse("/auth/admin/pending", status_code=303)


@router.get("/admin/logout")
def admin_logout():
    response = RedirectResponse("/auth/admin/login", status_code=303)
    response.delete_cookie("admin_key", path="/")
    return response
