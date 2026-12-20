from sqlalchemy import String, CheckConstraint, Uuid, DateTime, Enum, ForeignKey, func
from sqlalchemy.orm import mapped_column, Mapped, relationship

import uuid

import enum

from datetime import datetime

from app.db.base import Base

class criticalityenum(str, enum.Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"

class assetstatusenum(str, enum.Enum):
    ACTIVE = "active"
    INACTIVE = "inactive"
    DECOMMISSIONED = "decommissioned"
    UNKNOWN = "unknown"

class environmentenum(str, enum.Enum):
    PRODUCTION = "production"
    STAGING = "staging"
    DEVELOPMENT = "development"
    TESTING = "testing"
    OTHER = "other"

class assettypeenum(str, enum.Enum):
    SERVER = "server"
    WORKSTATION = "workstation"
    NETWORK_DEVICE = "network_device"
    VIRTUAL_MACHINE = "virtual_machine"
    CONTAINER = "container"
    DATABASE = "database"
    APPLICATION = "application"
    CLOUD_SERVICE = "cloud_service"
    IOT_DEVICE = "iot_device"
    OTHER = "other"


class Asset(Base):
    __tablename__ = "assets"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id"), nullable=False)
    organization: Mapped["Organization"] = relationship(
    "Organization",
    back_populates="assets"
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    hostname: Mapped[str] = mapped_column(String(255), nullable=True)
    asset_type: Mapped[assettypeenum] = mapped_column(Enum(
        assettypeenum,
        name="asset_type_enum",
        values_callable=lambda enum_cls: [member.value for member in enum_cls]
    ))
    description: Mapped[str] = mapped_column(String(255), nullable=True)
    ip_address: Mapped[str] = mapped_column(String(255), nullable=True)
    operating_system: Mapped[str] = mapped_column(String(255), nullable=True)
    environment: Mapped[environmentenum] = mapped_column(Enum(
        environmentenum,
        name="environment_enum",
        values_callable=lambda enum_cls: [member.value for member in enum_cls]
    ))
    criticality: Mapped[criticalityenum] = mapped_column(Enum(
        criticalityenum,
        name="criticality_enum",
        values_callable=lambda enum_cls: [member.value for member in enum_cls]
    ))
    alerts: Mapped[list["Alert"]] = relationship(
    "Alert",
    back_populates="asset",
    )
    status: Mapped[assetstatusenum] = mapped_column(Enum(
        assetstatusenum,
        name="asset_status_enum",
        values_callable=lambda enum_cls: [member.value for member in enum_cls]
    ))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, onupdate=func.now(), server_default=func.now())