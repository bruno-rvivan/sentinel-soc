
import uuid
from datetime import datetime
from enum import Enum

from sqlalchemy import (
    DateTime,
    Enum as SQLAlchemyEnum,
    ForeignKey,
    String,
    func,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


class AlertCategory(str, Enum):
    AUTHENTICATION = "authentication"
    MALWARE = "malware"
    NETWORK = "network"
    ENDPOINT = "endpoint"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    DATA_EXFILTRATION = "data_exfiltration"
    POLICY_VIOLATION = "policy_violation"
    OTHER = "other"


class AlertSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFORMATIONAL = "informational"


class AlertStatus(str, Enum):
    NEW = "new"
    ACKNOWLEDGED = "acknowledged"
    INVESTIGATING = "investigating"
    RESOLVED = "resolved"
    DISMISSED = "dismissed"


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[uuid.UUID] = mapped_column(
        primary_key=True,
        default=uuid.uuid4,
    )

    organization_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("organizations.id"),
        nullable=False,
    )

    asset_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("assets.id"),
        nullable=True,
    )

    title: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    description: Mapped[str | None] = mapped_column(
        String(1000),
        nullable=True,
    )

    source: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
    )

    source_alert_id: Mapped[str | None] = mapped_column(
        String(255),
        nullable=True,
    )

    category: Mapped[AlertCategory] = mapped_column(
        SQLAlchemyEnum(
            AlertCategory,
            name="alert_category_enum",
            values_callable=lambda enum_cls: [
                member.value for member in enum_cls
            ],
        ),
        nullable=False,
    )

    severity: Mapped[AlertSeverity] = mapped_column(
        SQLAlchemyEnum(
            AlertSeverity,
            name="alert_severity_enum",
            values_callable=lambda enum_cls: [
                member.value for member in enum_cls
            ],
        ),
        nullable=False,
    )

    investigations: Mapped[list["Investigation"]] = relationship(
        "Investigation",
        secondary="investigation_alerts",
        back_populates="alerts",
    )

    status: Mapped[AlertStatus] = mapped_column(
        SQLAlchemyEnum(
            AlertStatus,
            name="alert_status_enum",
            values_callable=lambda enum_cls: [
                member.value for member in enum_cls
            ],
            server_default=AlertStatus.NEW.value
        ),
        nullable=False,
        default=AlertStatus.NEW,
    )

    detected_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
    )

    received_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    raw_event: Mapped[dict | None] = mapped_column(
        JSONB,
        nullable=True,
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
        onupdate=func.now(),
    )

    organization: Mapped["Organization"] = relationship(
        "Organization",
        back_populates="alerts",
    )

    asset: Mapped["Asset | None"] = relationship(
        "Asset",
        back_populates="alerts",
    )
