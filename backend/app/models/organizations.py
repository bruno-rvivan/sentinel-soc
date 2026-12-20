from sqlalchemy import String, Uuid, Enum, DateTime, func
from sqlalchemy.orm import mapped_column, Mapped, relationship

import uuid

import enum

from datetime import datetime

from app.db.base import Base

class organizationstatusenum(str, enum.Enum):
    ACTIVE = "active"
    SUSPENDED = "suspended"


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    slug: Mapped[str] = mapped_column(String(255), nullable=False, unique=True)
    users: Mapped[list["User"]] = relationship("User", back_populates="organization")
    assets: Mapped[list["Asset"]] = relationship(
    "Asset",
    back_populates="organization"
    )
    investigations: Mapped[list["Investigation"]] = relationship(
        "Investigation",
        back_populates="organization"
    )
    alerts: Mapped[list["Alert"]] = relationship(
    "Alert",
    back_populates="organization",
    )
    status: Mapped[organizationstatusenum] = mapped_column(Enum(
        organizationstatusenum,
        name="organization_status_enum",
        values_callable=lambda enum_cls: [member.value for member in enum_cls]
    ), nullable=False, default=organizationstatusenum.ACTIVE)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, onupdate=func.now(), server_default=func.now())