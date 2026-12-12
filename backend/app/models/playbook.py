from datetime import datetime

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.sql import func

from app.core.database import Base


class Playbook(Base):
    """
    An ordered set of response actions for one kind of alert.

    A response policy allows SEER to take a single action. A playbook is
    for attacks where one action is not enough: block the address, end the
    attacker's sessions, lock the account they were using, then check
    whether any of it worked.

    Steps run one at a time, and each goes through the normal approval
    rules. A step needing approval holds the run until someone decides, so
    a playbook never becomes a way around the two-person rule.
    """

    __tablename__ = "playbooks"

    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_playbook_tenant_name"),
        # NULL for an administrator's own playbooks, which may be many.
        Index("ix_playbooks_tenant_library_key", "tenant_id", "library_key", unique=True),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    tenant_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    name: Mapped[str] = mapped_column(String(120), nullable=False)

    description: Mapped[str] = mapped_column(Text, nullable=False, default="")

    # The detection rule this playbook answers. "*" matches any rule, which
    # is useful for a catch-all at high severity.
    rule_name: Mapped[str] = mapped_column(
        String(255),
        nullable=False,
        default="*",
        server_default="*",
    )

    # Detection rules this playbook answers besides rule_name, with "*"
    # wildcards ("persistence:*"), and MITRE ATT&CK techniques it covers
    # ("T1547" covers T1547.001). Used by the built-in library; a playbook
    # with either list is not a catch-all, whatever rule_name says.
    match_rules: Mapped[list | None] = mapped_column(JSON, nullable=True)
    match_techniques: Mapped[list | None] = mapped_column(JSON, nullable=True)

    # What the playbook answers, for people: ATT&CK tactics and techniques,
    # OWASP Top 10 categories. {"tactics": [...], "mitre": [{"id", "name"}],
    # "owasp": [{"id", "name"}]}
    frameworks: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    # Set when the playbook came from SEER's library, so it can be restored
    # to the shipped version.
    library_key: Mapped[str | None] = mapped_column(String(80), nullable=True)
    library_version: Mapped[int | None] = mapped_column(Integer, nullable=True)

    # Alerts below this severity are ignored.
    minimum_severity: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=4,
        server_default="4",
    )

    # A playbook written by an administrator starts off, until someone has
    # read its steps. SEER's library playbooks are installed switched on.
    enabled: Mapped[bool] = mapped_column(
        Boolean,
        nullable=False,
        default=False,
        server_default="false",
    )

    # [{"action": "agent_block_ip", "parameters": {...},
    #   "continue_on_failure": false}, ...]
    steps: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    # Minutes to watch the attacker after the last step before deciding
    # whether the attack stopped. Zero skips the check.
    verify_minutes: Mapped[int] = mapped_column(
        Integer,
        nullable=False,
        default=10,
        server_default="10",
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


class PlaybookRun(Base):
    """
    One execution of a playbook against one alert.

    The run is what an analyst watches: which step it is on, what each step
    did, and whether the attack carried on afterwards.
    """

    __tablename__ = "playbook_runs"

    __table_args__ = (
        # One run per playbook per alert: a re-detected alert must not make
        # the same playbook block the same address twice.
        Index(
            "ix_playbook_runs_playbook_alert",
            "playbook_id",
            "alert_id",
            unique=True,
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True)

    tenant_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("organizations.id"),
        nullable=False,
        index=True,
    )

    playbook_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("playbooks.id"),
        nullable=False,
        index=True,
    )

    alert_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("alerts.id"),
        nullable=False,
        index=True,
    )

    # RUNNING: a step is executing.
    # WAITING_APPROVAL: a step needs a decision before the run continues.
    # VERIFYING: steps are done, watching for further activity.
    # STOPPED: the attack stopped after the steps ran.
    # CONTINUED: activity carried on, so a person is needed.
    # FAILED: a step failed and the playbook does not continue past it.
    # CANCELLED: a step was rejected.
    status: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default="RUNNING",
        index=True,
    )

    # Which step of the playbook's list is current.
    step_index: Mapped[int] = mapped_column(Integer, nullable=False, default=0)

    # One entry per step attempted: action, response id, outcome.
    step_results: Mapped[list] = mapped_column(JSON, nullable=False, default=list)

    # Who SEER was acting against, so the verification knows what to watch
    # for. One of an address, a hostname or an account name.
    subject_kind: Mapped[str | None] = mapped_column(String(20), nullable=True)
    subject_value: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # When the last step finished. The verification counts activity after
    # this moment, so the attacker's behaviour before SEER acted is not held
    # against them. Stored rather than worked out from verify_minutes, which
    # an admin may change while a run is in flight.
    steps_finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )

    # When the verification check becomes due.
    verify_after: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
        index=True,
    )

    # A sentence an analyst can read without opening anything else.
    outcome: Mapped[str | None] = mapped_column(Text, nullable=True)

    started_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        server_default=func.now(),
    )

    finished_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True),
        nullable=True,
    )
