"""
ORM Models for CDR Portal Auth
"""

from sqlalchemy import Column, Integer, String, Boolean, DateTime, Enum as SAEnum
from sqlalchemy.sql import func
import enum
from auth.database import Base


class SubscriptionType(str, enum.Enum):
    ONE_MONTH  = "1_month"
    SIX_MONTHS = "6_months"
    ONE_YEAR   = "1_year"


# Max CDRs allowed per plan (None = unlimited).
PLAN_CDR_LIMIT: dict[str, int | None] = {
    "1_month":  30,
    "6_months": None,
    "1_year":   None
}



# Subscription duration in days per plan.
PLAN_DURATION_DAYS: dict[str, int] = {
    "1_month":  30,
    "6_months": 180,
    "1_year":   365,
}


class UserStatus(str, enum.Enum):
    PENDING_EMAIL  = "pending_email"   # OTP not yet verified
    PENDING_PAYMENT = "pending_payment" # OTP ok, awaiting admin approval
    ACTIVE         = "active"          # Admin approved
    EXPIRED        = "expired"         # Subscription lapsed
    REJECTED       = "rejected"        # Admin rejected


class User(Base):
    __tablename__ = "users"

    id                 = Column(Integer, primary_key=True, index=True)
    username           = Column(String(100), unique=True, index=True, nullable=False)
    email              = Column(String(200), unique=True, index=True, nullable=False)
    hashed_password    = Column(String(255), nullable=False)
    transaction_id     = Column(String(100), nullable=False)
    subscription_type  = Column(SAEnum(SubscriptionType), nullable=False)
    cdr_limit          = Column(Integer, nullable=True)   # NULL = unlimited
    status             = Column(SAEnum(UserStatus), default=UserStatus.PENDING_EMAIL)
    email_otp          = Column(String(10), nullable=True)
    email_otp_expires  = Column(DateTime(timezone=True), nullable=True)
    email_verified     = Column(Boolean, default=False)
    login_otp          = Column(String(10), nullable=True)
    login_otp_expires  = Column(DateTime(timezone=True), nullable=True)
    subscription_start = Column(DateTime(timezone=True), nullable=True)
    subscription_end   = Column(DateTime(timezone=True), nullable=True)
    created_at         = Column(DateTime(timezone=True), server_default=func.now())
    approved_at        = Column(DateTime(timezone=True), nullable=True)

    uploads_used = Column(Integer, default=0, nullable=False)

    @property
    def uploads_remaining(self):
        """Number of remaining single CDR uploads for Basic users (30 max)."""
        if self.subscription_type == SubscriptionType.ONE_MONTH:
            limit = 30
            remaining = limit - (self.uploads_used or 0)
            return remaining if remaining > 0 else 0
        return None   # unlimited for Standard / Extended
