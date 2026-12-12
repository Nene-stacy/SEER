
"""Scheduled background jobs for SEER."""

import logging
from datetime import datetime, timezone

from app.core.database import SessionLocal
from app.models.organization import Organization
from app.services.detection import detect_configured_rules


logger = logging.getLogger(__name__)


def run_scheduled_detection() -> None:
    """
    Run enabled, supported detection rules for each organization.

    Each organization gets its own database session so an error
    processing one organization does not stop the others.
    """

    logger.info("SEER scheduled detection job started")
    lookup_db = SessionLocal()

    try:
        # Every organization gets detection: those without saved rules
        # still have the default brute-force rule.
        organization_rows = (
            lookup_db.query(Organization.id)
            .order_by(Organization.id.asc())
            .all()
        )

        organization_ids = [
            row[0] for row in organization_rows
        ]

    except Exception:
        lookup_db.rollback()
        logger.exception(
            "Could not list organizations for scheduled detection"
        )
        return

    finally:
        lookup_db.close()

    for organization_id in organization_ids:
        db = SessionLocal()

        try:
            alerts = detect_configured_rules(
                db=db,
                tenant_id=organization_id,
                now=datetime.now(timezone.utc),
            )

            if alerts:
                logger.info(
                    "Scheduled detection generated %d alert(s) "
                    "for organization %s",
                    len(alerts),
                    organization_id,
                )

        except Exception:
            db.rollback()
            logger.exception(
                "Scheduled detection failed for organization %s",
                organization_id,
            )

        finally:
            db.close()


def run_command_expiry() -> None:
    """Close agent commands nobody ran in time, so responses never hang."""

    from app.services.agent_commands import expire_old_commands

    db = SessionLocal()

    try:
        count = expire_old_commands(db)

        if count:
            logger.info("Expired %d unrun agent command(s)", count)

    except Exception:
        db.rollback()
        logger.exception("Agent command expiry failed")

    finally:
        db.close()


def run_playbook_checks() -> None:
    """
    Decide whether playbook responses actually stopped the attacker, and
    give up on steps whose approval never came.
    """

    from app.services.playbook_library import install_everywhere
    from app.services.playbooks import expire_stalled_runs, run_due_verifications

    db = SessionLocal()

    try:
        # A new organization (or a SEER upgrade with new library playbooks)
        # gets SEER's built-in playbooks within a minute, switched on.
        added = install_everywhere(db)

        if added:
            logger.info("Installed %d built-in playbook(s)", added)

        for run in run_due_verifications(db):
            logger.info("Playbook run %d finished as %s", run.id, run.status)

        abandoned = expire_stalled_runs(db)

        if abandoned:
            logger.info("Abandoned %d playbook run(s) awaiting approval", abandoned)

    except Exception:
        db.rollback()
        logger.exception("Playbook checks failed")

    finally:
        db.close()


def run_vulnerability_prioritisation() -> None:
    """
    Rescore open findings against what is happening right now.

    A scan tells SEER what is weak. Only the logs tell it what is being
    attacked, and those arrive continuously, so the order of work has to
    be revisited without waiting for the next scan. A finding that was
    fourth on the list last night is first the moment traffic starts
    arriving at the port it describes.
    """

    from app.services.vulnerability import escalation, exploited, management, risk, scanning
    from app.models.vulnerability import VulnerabilityTarget

    lookup_db = SessionLocal()

    try:
        organization_ids = [
            row[0]
            for row in lookup_db.query(Organization.id)
            .order_by(Organization.id.asc())
            .all()
        ]
    except Exception:
        lookup_db.rollback()
        logger.exception("Could not list organizations for vulnerability scoring")
        return
    finally:
        lookup_db.close()

    # One refresh for every organization: the catalogue is the same for
    # all of them and it is cached for a day.
    exploited.refresh()

    for organization_id in organization_ids:
        db = SessionLocal()

        try:
            targets = (
                db.query(VulnerabilityTarget)
                .filter(VulnerabilityTarget.tenant_id == organization_id)
                .all()
            )

            if not targets:
                continue

            for target in targets:
                risk.rescore_target(db, target, commit=False)

            db.commit()

            for target in targets:
                escalation.escalate_findings_under_attack(db, target)

            # Recurring assessment, for targets set to check themselves.
            for target in management.due_scans(db):
                if target.tenant_id != organization_id:
                    continue

                try:
                    scanning.run_scan(db, target)
                except Exception:
                    db.rollback()
                    logger.exception(
                        "Scheduled assessment failed for target %s", target.id
                    )

        except Exception:
            db.rollback()
            logger.exception(
                "Vulnerability scoring failed for organization %s", organization_id
            )

        finally:
            db.close()


def run_retention_job() -> None:
    """
    Age out data that is past its retention period.

    Runs daily rather than hourly: it is housekeeping, and a long-running
    delete should not compete with ingestion more often than it must.
    """

    from app.services.retention import run_retention

    db = SessionLocal()

    try:
        removed = run_retention(db)

        if any(removed.values()):
            logger.info(
                "Retention removed %s",
                ", ".join(f"{count} {name}" for name, count in removed.items() if count),
            )

    except Exception:
        db.rollback()
        logger.exception("Retention job failed")

    finally:
        db.close()
