
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
import os
import logging

from apscheduler.schedulers.background import BackgroundScheduler
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from app.api import ai
from app.api import investigations
from app.api import oob as oob_api
from app.api.auth import router as auth_router
from app.api.events import router as events_router
from app.api.users import router as users_router
from app.api.alerts import router as alerts_router
from app.api.detection import router as detection_router
from app.api.alert_workflow import router as alert_workflow_router
from app.api.detection_rules import router as detection_rules_router
from app.services.scheduler import (
    run_command_expiry,
    run_playbook_checks,
    run_retention_job,
    run_scheduled_detection,
    run_vulnerability_prioritisation,
)
from app.api.integration_credentials import (
router as integration_credentials_router,
)
from app.api.incidents import router as incidents_router
from app.api.responses import router as responses_router
from app.api.response_policies import router as response_policies_router
from app.api.integration_configs import router as integration_configs_router
from app.api.ingest import router as ingest_router
from app.api.data_sources import router as data_sources_router
from app.api.organization import router as organization_router
from app.api.playbooks import router as playbooks_router
from app.api.notifications import router as notifications_router
from app.api.audit import router as audit_router
from app.api.reports import router as reports_router
from app.api.vulnerabilities import router as vulnerabilities_router
from app.api.agent import router as agent_router
from app.services.soar import automated_actions  # noqa: F401
logger = logging.getLogger(__name__)


# How often the detection templates are refreshed, in hours. Zero turns
# the refresh off for an air-gapped install, which then keeps the set
# bundled with SEER until someone updates it by hand.
_TEMPLATE_REFRESH_HOURS = max(0, int(os.getenv("SEER_TEMPLATE_REFRESH_HOURS", "24") or 0)) or 24
_TEMPLATE_REFRESH_ENABLED = os.getenv("SEER_TEMPLATE_AUTO_UPDATE", "true").lower() not in ("0", "false", "no")


def run_template_refresh() -> None:
    """Fetch the current community templates. Never raises."""

    if not _TEMPLATE_REFRESH_ENABLED:
        return

    try:
        from app.services.vulnerability.templates import store

        if store.seconds_until_update_allowed() > 0 or store.status()["updating"]:
            return

        meta = store.update()
        logger.info(
            "Detection templates refreshed: %s checks ready to run",
            meta.get("runnable"),
        )
    except Exception as error:  # the scan must not depend on this
        logger.info("Detection templates not refreshed this time: %s", error)


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Start scheduled detection with SEER and stop it on shutdown."""

    scheduler = BackgroundScheduler(timezone=timezone.utc)

    scheduler.add_job(
        run_scheduled_detection,
        trigger="interval",
        minutes=1,
        id="seer_scheduled_detection",
        name="SEER scheduled detection",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
        misfire_grace_time=30,
    )

    scheduler.add_job(
        run_command_expiry,
        trigger="interval",
        minutes=1,
        id="seer_agent_command_expiry",
        name="SEER agent command expiry",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )

    scheduler.add_job(
        run_playbook_checks,
        trigger="interval",
        minutes=1,
        id="seer_playbook_checks",
        name="SEER playbook verification",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )

    # Less often than detection: the inputs are the last seven days of
    # activity and a catalogue that changes a few times a week.
    scheduler.add_job(
        run_vulnerability_prioritisation,
        trigger="interval",
        minutes=15,
        id="seer_vulnerability_prioritisation",
        name="SEER vulnerability prioritisation",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )

    # Housekeeping. Without it the database grows until the disk is full
    # and SEER stops accepting events, which is a silent failure.
    scheduler.add_job(
        run_retention_job,
        trigger="interval",
        hours=24,
        id="seer_retention",
        name="SEER data retention",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
    )

    # Detection templates go stale fast: a new CVE gets a community
    # template within days. Refresh them on a schedule so an organization
    # without anyone watching still gets this week's checks. The job is
    # quiet about failure: no internet means the bundled set keeps working.
    scheduler.add_job(
        run_template_refresh,
        trigger="interval",
        hours=_TEMPLATE_REFRESH_HOURS,
        id="seer_template_refresh",
        name="SEER detection template refresh",
        replace_existing=True,
        max_instances=1,
        coalesce=True,
        next_run_time=datetime.now(timezone.utc) + timedelta(minutes=2),
    )

    scheduler.start()
    app.state.scheduler = scheduler

    logger.info("SEER scheduled detection started")

    try:
        yield
    finally:
        scheduler.shutdown(wait=True)
        logger.info("SEER scheduled detection stopped")


app = FastAPI(
    title="SEER",
    description=(
        "Your virtual SOC. SIEM and SOAR platform "
        "for security monitoring"
    ),
    version="0.1.0",
    lifespan=lifespan,
)

# Headers every answer carries. Caddy sets the same ones in front of SEER;
# these cover the API when it is reached without Caddy (the dev server).
#   * SEER is never shown inside another site's frame, so a page cannot
#     overlay the sign-in form and trick someone into clicking (clickjacking).
#   * Browsers must not guess a file's type, so an uploaded file can never
#     be run as a script.
#   * No Referer is sent, so the token in an invitation or reset link never
#     leaks to another site the page loads something from.
SECURITY_HEADERS = {
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
}


@app.middleware("http")
async def security_headers(request, call_next):
    response = await call_next(request)

    for name, value in SECURITY_HEADERS.items():
        response.headers.setdefault(name, value)

    return response


app.include_router(auth_router)
app.include_router(events_router)
app.include_router(users_router)
app.include_router(alerts_router)
app.include_router(detection_router)
app.include_router(alert_workflow_router)
app.include_router(detection_rules_router)
app.include_router(integration_credentials_router)
app.include_router(ai.router)
app.include_router(investigations.router)
app.include_router(incidents_router)
app.include_router(responses_router)
app.include_router(response_policies_router)
app.include_router(integration_configs_router)
app.include_router(ingest_router)
app.include_router(data_sources_router)
app.include_router(organization_router)
app.include_router(playbooks_router)
app.include_router(notifications_router)
app.include_router(audit_router)
app.include_router(reports_router)
app.include_router(vulnerabilities_router)
app.include_router(oob_api.router)
app.include_router(agent_router)

@app.get("/")
def root():
    return {
        "name": "SEER",
        "status": "online",
        "version": "0.1.0",
    }


@app.get("/health")
def health():
    return {
        "status": "healthy",
    }


# The built dashboard (frontend/dist, from `npm run build`) is mounted here
# by compose.yaml, at the path the dashboard itself is built to be served
# from (see frontend/vite.config.ts's "base"). The public landing page is
# served separately, directly by Caddy, at the site's root.
_DASHBOARD_DIR = os.getenv("SEER_DASHBOARD_DIR", "static/dashboard")


class DashboardFiles(StaticFiles):
    """
    The dashboard's files, with every other /app/... path answered by the
    dashboard itself. Links such as /app/signup, /app/accept-invite?token=
    and /app/alerts/12 are screens of one page, not files on disk.
    """

    async def get_response(self, path, scope):
        try:
            response = await super().get_response(path, scope)
        except StarletteHTTPException as error:
            if error.status_code != 404:
                raise
            response = None

        if response is None or response.status_code == 404:
            # A missing asset (a .js or .css file) stays a 404, so a broken
            # build shows up as an error rather than as a blank page.
            if os.path.splitext(path)[1]:
                return response or await super().get_response(path, scope)
            return await super().get_response("index.html", scope)

        return response


if os.path.isdir(_DASHBOARD_DIR):
    app.mount(
        "/app",
        DashboardFiles(directory=_DASHBOARD_DIR, html=True),
        name="dashboard",
    )
else:
    logger.info(
        "Dashboard not mounted: %s not found. Run `npm run build` in "
        "frontend/ before starting SEER.",
        _DASHBOARD_DIR,
    )
