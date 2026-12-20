from app.db.database import engine
from app.db.base import Base

from sqlalchemy.orm import sessionmaker
from sqlalchemy import text

from app.models.organizations import Organization, organizationstatusenum
from app.models.users import User, UserStatusEnum, UserRoleEnum
from app.models.assets import Asset, assettypeenum, criticalityenum, assetstatusenum, environmentenum

import uuid

Base.metadata.create_all(bind=engine)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

db = SessionLocal()



import uuid
from datetime import datetime, timezone

from app.models import (
    Organization,
    Asset,
    Alert,
    Investigation,
)
from app.models.assets import (
    assettypeenum,
    environmentenum,
    criticalityenum,
    assetstatusenum,
)
from app.models.alert import (
    AlertCategory,
    AlertSeverity,
    AlertStatus,
)
from app.models.investigations import (
    Investigationstatusenum,
    Priorityenum,
    Initiatedbyenum,
)


def test_investigation_alert():
    db = SessionLocal()

    try:
        # 1. Criar organização
        organization = Organization(
            name="Investigation Alert Test",
            slug=f"investigation-alert-{uuid.uuid4().hex[:8]}",
        )

        db.add(organization)
        db.flush()

        # 2. Criar ativo
        asset = Asset(
            organization_id=organization.id,
            name="Test Server",
            asset_type=assettypeenum.SERVER,
            environment=environmentenum.PRODUCTION,
            criticality=criticalityenum.HIGH,
            status=assetstatusenum.ACTIVE,
        )

        db.add(asset)
        db.flush()

        # 3. Criar dois alertas
        alert_1 = Alert(
            organization_id=organization.id,
            asset_id=asset.id,
            title="Multiple failed logins",
            description="Several failed authentication attempts.",
            source="test",
            category=AlertCategory.AUTHENTICATION,
            severity=AlertSeverity.HIGH,
            status=AlertStatus.NEW,
            detected_at=datetime.now(timezone.utc),
        )

        alert_2 = Alert(
            organization_id=organization.id,
            asset_id=asset.id,
            title="Suspicious network activity",
            description="Unusual outbound network traffic.",
            source="test",
            category=AlertCategory.NETWORK,
            severity=AlertSeverity.MEDIUM,
            status=AlertStatus.NEW,
            detected_at=datetime.now(timezone.utc),
        )

        db.add_all([alert_1, alert_2])
        db.flush()

        # 4. Criar investigação
        investigation = Investigation(
            organization_id=organization.id,
            title="Investigation - Multiple security alerts",
            description="Testing the N:N relationship.",
            status=Investigationstatusenum.PENDING,
            priority=Priorityenum.HIGH,
            initiated_by=Initiatedbyenum.SYSTEM,
        )

        db.add(investigation)
        db.flush()

        # 5. Associar alertas à investigação
        investigation.alerts.extend([alert_1, alert_2])

        db.commit()

        print("\n--- TESTE 1: INVESTIGATION -> ALERTS ---")

        db.refresh(investigation)

        print(f"Investigation: {investigation.title}")
        print(f"Associated alerts: {len(investigation.alerts)}")

        assert len(investigation.alerts) == 2

        for alert in investigation.alerts:
            print(f"- {alert.title}")

        print("\n--- TESTE 2: ALERT -> INVESTIGATIONS ---")

        db.refresh(alert_1)
        db.refresh(alert_2)

        assert investigation in alert_1.investigations
        assert investigation in alert_2.investigations

        print(f"{alert_1.title}: {len(alert_1.investigations)} investigation(s)")
        print(f"{alert_2.title}: {len(alert_2.investigations)} investigation(s)")

        print("\n--- TESTE 3: PERSISTENCE ---")

        investigation_id = investigation.id
        alert_1_id = alert_1.id

        db.close()
        db = SessionLocal()

        persisted_investigation = db.get(Investigation, investigation_id)
        persisted_alert = db.get(Alert, alert_1_id)

        assert persisted_investigation is not None
        assert persisted_alert is not None

        assert persisted_alert in persisted_investigation.alerts
        assert persisted_investigation in persisted_alert.investigations

        print("Association persisted successfully!")
        print(f"Investigation: {persisted_investigation.title}")
        print(f"Alert: {persisted_alert.title}")

        print("\nTESTE CONCLUÍDO COM SUCESSO!")

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


if __name__ == "__main__":
    test_investigation_alert()
