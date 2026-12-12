from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.core.tenant import get_db
from app.core.permissions import (
    require_roles,
    ORG_ADMIN,
    ANALYST,
    VIEWER,
)

from app.models.user import User
from app.models.response_action import ResponseAction

from app.schemas.response import (
    ResponseRequestCreate,
    ResponseDecisionCreate,
    ResponseActionRead,
)

from app.services.response_management import (
    create_response_request,
    decide_response_request,
    execute_response_request,
)

router = APIRouter(
    prefix="/api/v1/responses",
    tags=["Response Management"],
)

WRITERS = (ORG_ADMIN, ANALYST)
READERS = (ORG_ADMIN, ANALYST, VIEWER)

@router.post(
    "/",
    response_model=ResponseActionRead,
    status_code=status.HTTP_201_CREATED,
)
def create_response(
    payload: ResponseRequestCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITERS)),
):
    """Create a response request initiated by an analyst."""

    return create_response_request(
        db=db,
        tenant_id=current_user.organization_id,
        action_name=payload.action_name,
        alert_id=payload.alert_id,
        incident_id=payload.incident_id,
        source="HUMAN",
        parameters=payload.parameters,
        requested_by=current_user.id,
    )

@router.get(
    "/",
    response_model=list[ResponseActionRead],
)
def list_responses(
    skip: int = 0,
    limit: int = 50,
    status_filter: str | None = Query(default=None, alias="status", max_length=30),
    alert_id: int | None = None,
    incident_id: int | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*READERS)),
):
    """List response requests for the authenticated organization."""

    query = db.query(ResponseAction).filter(
        ResponseAction.tenant_id == current_user.organization_id
    )

    if status_filter:
        query = query.filter(ResponseAction.status == status_filter.upper())

    if alert_id is not None:
        query = query.filter(ResponseAction.alert_id == alert_id)

    if incident_id is not None:
        query = query.filter(ResponseAction.incident_id == incident_id)

    return (
        query
        .order_by(ResponseAction.requested_at.desc())
        .offset(max(skip, 0))
        .limit(min(max(limit, 1), 100))
        .all()
    )

@router.post(
    "/{response_id}/decision",
    response_model=ResponseActionRead,
)
def decide_response(
    response_id: int,
    payload: ResponseDecisionCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITERS)),
):
    """Approve or reject a pending response request."""

    response = decide_response_request(
        db=db,
        tenant_id=current_user.organization_id,
        response_action_id=response_id,
        reviewer_id=current_user.id,
        decision=payload.decision,
        comments=payload.comments,
    )

    # A playbook step is carried out by the approval itself.
    if response.status == "APPROVED" and payload.execute_now:
        response = execute_response_request(
            db=db,
            tenant_id=current_user.organization_id,
            response_action_id=response.id,
        )

    return response

@router.post(
    "/{response_id}/execute",
    response_model=ResponseActionRead,
)
def execute_response(
    response_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITERS)),
):
    """Execute an approved response request."""

    return execute_response_request(
        db=db,
        tenant_id=current_user.organization_id,
        response_action_id=response_id,
    )

@router.post(
    "/{response_id}/undo",
    response_model=ResponseActionRead,
)
def undo_response_action(
    response_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(*WRITERS)),
):
    """Lift an agent block or account lock before it expires on its own."""

    from app.services.agent_commands import undo_response

    response = (
        db.query(ResponseAction)
        .filter(
            ResponseAction.id == response_id,
            ResponseAction.tenant_id == current_user.organization_id,
        )
        .first()
    )

    if response is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Response request not found.")

    undo_response(db, response, current_user.id)
    db.refresh(response)

    return response
