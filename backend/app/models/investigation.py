from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import Column, DateTime, ForeignKey, String, Table, Uuid, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


investigation_events = Table(
    "investigation_events",
    Base.metadata,
    Column("investigation_id", Uuid, ForeignKey("investigations.id", ondelete="CASCADE"), primary_key=True),
    Column("event_id", Uuid, ForeignKey("security_events.id", ondelete="CASCADE"), primary_key=True),
)


class Investigation(Base):
    """A user-initiated or agent-assisted analysis of local evidence."""

    __tablename__ = "investigations"

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    question: Mapped[str] = mapped_column(String(1000), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    summary: Mapped[str | None] = mapped_column(String(4000), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, server_default=func.now())
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    confirmed_by: Mapped[str | None] = mapped_column(String(120), nullable=True)
    confirmed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    events: Mapped[list["SecurityEvent"]] = relationship(
        secondary=investigation_events,
        back_populates="investigations",
    )
