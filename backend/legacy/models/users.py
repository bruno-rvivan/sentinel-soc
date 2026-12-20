from sqlalchemy import String, CheckConstraint, Uuid, DateTime, Enum, ForeignKey, func, UniqueConstraint
from sqlalchemy.orm import mapped_column, Mapped, relationship

import enum

import uuid

from app.db.base import Base

from datetime import datetime

class UserRoleEnum(str, enum.Enum):
    OWNER = "owner"
    ADMIN = "admin"
    ANALYST = "analyst"

class UserStatusEnum(str, enum.Enum):
    ACTIVE = "active"
    DISABLED = "disabled"


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("organization_id", "email", name="uq_users_org_email"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    organization: Mapped["Organization"] = relationship("Organization", back_populates="users")
    email: Mapped[str] = mapped_column(String(255), nullable=False)
    full_name: Mapped[str] = mapped_column(String(255), nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    role: Mapped[UserRoleEnum] = mapped_column(
    Enum(
        UserRoleEnum,
        name="user_role_enum",
        values_callable=lambda enum_cls: [member.value for member in enum_cls]
    ),
    nullable=False
    )
    status: Mapped[UserStatusEnum] = mapped_column(Enum(
        UserStatusEnum,
        name="user_status_enum",
        values_callable=lambda enum_cls: [member.value for member in enum_cls]
    ), nullable=False, default=UserStatusEnum.ACTIVE)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, onupdate=func.now(), server_default=func.now())
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
