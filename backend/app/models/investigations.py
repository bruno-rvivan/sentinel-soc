from sqlalchemy import String, Uuid, Enum, DateTime, func, ForeignKey, Text
from sqlalchemy.orm import mapped_column, Mapped, relationship

import uuid

import enum

from datetime import datetime

from app.db.base import Base

class Investigationstatusenum(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"

class Priorityenum(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class Initiatedbyenum(str, enum.Enum):
    HUMAN = "human"
    SYSTEM = "system"
    AGENT = "agent"

class Investigation(Base):
    __tablename__ = "investigations"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    organization: Mapped["Organization"] = relationship("Organization", back_populates="investigations")
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=True)
    alerts: Mapped[list["Alert"]] = relationship(
        "Alert",
        secondary="investigation_alerts",
        back_populates="investigations",
    )
    status: Mapped[Investigationstatusenum] = mapped_column(Enum(Investigationstatusenum, name="investigation_status_enum", values_callable=lambda enum_cls: [member.value for member in enum_cls]), nullable=False)
    priority: Mapped[Priorityenum] = mapped_column(Enum(Priorityenum, name="investigation_priority_enum", values_callable=lambda enum_cls: [member.value for member in enum_cls]), nullable=False)
    initiated_by: Mapped[Initiatedbyenum] = mapped_column(Enum(Initiatedbyenum, name="investigation_initiated_by_enum", values_callable=lambda enum_cls: [member.value for member in enum_cls]), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, onupdate=func.now(), server_default=func.now())
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=True)
    summary: Mapped[str] = mapped_column(Text, nullable=True)
