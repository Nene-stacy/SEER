
from dataclasses import dataclass
from typing import Any, Callable

from fastapi import HTTPException, status
from sqlalchemy.orm import Session

from app.models.alert import Alert
from app.models.user import User
from app.services.soar.actors import SystemActor


ActionActor = User | SystemActor

ActionHandler = Callable[
    [Session, Alert, ActionActor, dict[str, Any]],
    dict[str, Any],
]


@dataclass(frozen=True)
class ActionDefinition:
    name: str
    description: str
    category: str
    requires_approval: bool
    destructive: bool = False
    # An organization may let SEER run this without a human when its
    # policy says so (reversible, limited actions only).
    auto_executable: bool = False


ACTION_DEFINITIONS = {
    "investigate": ActionDefinition(
        name="investigate",
        description="Coordinate an investigation of a security alert.",
        category="investigation",
        requires_approval=False,
    ),
    "enrich": ActionDefinition(
        name="enrich",
        description="Add contextual information to an alert.",
        category="investigation",
        requires_approval=False,
    ),
    "correlate": ActionDefinition(
        name="correlate",
        description="Find related security events and alerts.",
        category="investigation",
        requires_approval=False,
    ),
    "collect_forensics": ActionDefinition(
        name="collect_forensics",
        description="Collect approved forensic evidence from an endpoint.",
        category="forensics",
        requires_approval=True,
    ),
    "notify": ActionDefinition(
        name="notify",
        description="Send an authorized security notification.",
        category="communication",
        requires_approval=False,
    ),
    "create_incident": ActionDefinition(
        name="create_incident",
        description="Create an incident from related security alerts.",
        category="incident_management",
        requires_approval=False,
    ),
    "assign": ActionDefinition(
        name="assign",
        description="Assign an incident to an authorized analyst.",
        category="incident_management",
        requires_approval=False,
    ),
    "isolate_host": ActionDefinition(
        name="isolate_host",
        description="Restrict a host's network access.",
        category="containment",
        requires_approval=True,
        destructive=True,
    ),
    "block_ip": ActionDefinition(
        name="block_ip",
        description="Request a firewall rule to block an IP address.",
        category="containment",
        requires_approval=True,
        destructive=True,
    ),
    "agent_block_ip": ActionDefinition(
        name="agent_block_ip",
        description="Block an attacker's IP address on a server running the SEER agent, for a limited time.",
        category="containment",
        requires_approval=True,
        destructive=True,
        auto_executable=True,
    ),
    "agent_lock_account": ActionDefinition(
        name="agent_lock_account",
        description="Lock a user account on a server running the SEER agent, for a limited time.",
        category="containment",
        requires_approval=True,
        destructive=True,
        auto_executable=True,
    ),
    "agent_end_session": ActionDefinition(
        name="agent_end_session",
        description="Disconnect a logged-in user's session on a server running the SEER agent.",
        category="containment",
        requires_approval=True,
        destructive=True,
        auto_executable=True,
    ),
    # Ending a program cannot be undone, but it is limited to the exact
    # program from the alert: the agent refuses unless the process still
    # runs the same file (same SHA-256 fingerprint or path), and never ends
    # Windows' or Linux's own processes or security software. That makes it
    # safe to run unattended against a known-malware fingerprint or a
    # reverse shell, which is what an organization without a security team
    # needs most.
    "agent_kill_process": ActionDefinition(
        name="agent_kill_process",
        description="End a malicious program on a machine running the SEER agent (only the exact program from the alert).",
        category="containment",
        requires_approval=True,
        destructive=True,
        auto_executable=True,
    ),
    "agent_quarantine_file": ActionDefinition(
        name="agent_quarantine_file",
        description="Move a malicious file into a locked quarantine folder on a machine running the SEER agent. Can be restored.",
        category="containment",
        requires_approval=True,
        destructive=True,
        auto_executable=True,
    ),
    "agent_remove_persistence": ActionDefinition(
        name="agent_remove_persistence",
        description="Remove an autorun, scheduled task, service or planted file, keeping a backup so it can be restored.",
        category="remediation",
        requires_approval=True,
        destructive=True,
        auto_executable=True,
    ),
    # Cutting a machine off the network stops work on it, so a person always
    # decides. It lifts itself when its time runs out and keeps the machine
    # in contact with SEER so it can be released early.
    "agent_isolate_host": ActionDefinition(
        name="agent_isolate_host",
        description="Cut a machine running the SEER agent off from the network, except SEER, for a limited time.",
        category="containment",
        requires_approval=True,
        destructive=True,
        auto_executable=False,
    ),
    "disable_account": ActionDefinition(
        name="disable_account",
        description="Disable an account through an authorized identity integration.",
        category="containment",
        requires_approval=True,
        destructive=True,
    ),
    "remediate": ActionDefinition(
        name="remediate",
        description="Perform an approved remediation operation.",
        category="remediation",
        requires_approval=True,
        destructive=True,
    ),
    "report": ActionDefinition(
        name="report",
        description="Generate an investigation or incident report.",
        category="reporting",
        requires_approval=False,
    ),
}


class ActionRegistry:
    """Registers and executes approved SEER action handlers."""

    def __init__(self):
        self._handlers: dict[str, ActionHandler] = {}

    def register(
        self,
        action_name: str,
        handler: ActionHandler,
    ) -> None:
        action_name = action_name.strip().lower()

        if action_name not in ACTION_DEFINITIONS:
            raise ValueError(
                f"Unknown SEER action: {action_name}"
            )

        self._handlers[action_name] = handler

    def is_implemented(self, action_name: str) -> bool:
        return action_name.strip().lower() in self._handlers

    def get_available_actions(self) -> list[dict[str, Any]]:
        """Return available actions and their implementation status."""

        available = []

        for name, definition in ACTION_DEFINITIONS.items():
            available.append({
                "name": name,
                "description": definition.description,
                "category": definition.category,
                "requires_approval": definition.requires_approval,
                "destructive": definition.destructive,
                "implemented": name in self._handlers,
            })

        return available

    def execute(
        self,
        action_name: str,
        db: Session,
        alert: Alert,
        current_user: ActionActor,
        parameters: dict[str, Any] | None = None,
        approval_verified: bool = False,
    ) -> dict[str, Any]:
        """Validate and execute a registered action."""

        action_name = action_name.strip().lower()
        definition = ACTION_DEFINITIONS.get(action_name)

        if definition is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unknown SEER action.",
            )

        # Destructive actions always require verified approval.
        if (
            definition.requires_approval or definition.destructive
        ) and not approval_verified:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="This action requires an approval workflow.",
            )

        handler = self._handlers.get(action_name)

        if handler is None:
            raise HTTPException(
                status_code=status.HTTP_501_NOT_IMPLEMENTED,
                detail=(
                    f"The {action_name} action is not implemented yet."
                ),
            )

        # Enforce tenant isolation for both human and automated actors.
        if current_user.organization_id != alert.tenant_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Alert not found.",
            )

        if parameters is not None and not isinstance(parameters, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Action parameters must be an object.",
            )

        return handler(
            db,
            alert,
            current_user,
            parameters or {},
        )
action_registry = ActionRegistry()
