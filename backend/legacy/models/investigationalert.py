from sqlalchemy import Uuid, ForeignKey, UniqueConstraint
from sqlalchemy.orm import mapped_column, Mapped

import uuid

from app.db.base import Base

class InvestigationAlert(Base):
    __tablename__ = "investigation_alerts"
    __table_args__ = (
        UniqueConstraint("investigation_id", "alert_id", name="uq_investigation_alert"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    investigation_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), nullable=False)
    alert_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("alerts.id", ondelete="CASCADE"), nullable=False)