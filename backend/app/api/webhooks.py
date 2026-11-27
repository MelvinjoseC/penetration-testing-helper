import uuid
from typing import List, Any
from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.auth.deps import get_current_user, require_admin
from app.models.user import User
from app.models.webhook import WebhookSubscription
from app.schemas.webhook import WebhookCreate, WebhookResponse
from app.core.webhook import generate_webhook_secret, sign_payload
from app.core.audit import log_event

router = APIRouter(prefix="/webhooks", tags=["Webhooks"])

@router.post("", response_model=WebhookResponse, status_code=status.HTTP_201_CREATED)
def create_webhook(
    webhook_in: WebhookCreate,
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    request: Request
) -> Any:
    """
    Registers a new outbound webhook endpoint with generated HMAC-SHA256 signature secret.
    """
    secret = generate_webhook_secret()
    sub = WebhookSubscription(
        organization_id=current_user.organization_id,
        url=webhook_in.url,
        secret=secret,
        events=webhook_in.events,
        description=webhook_in.description,
        is_active=True
    )
    db.add(sub)
    db.commit()
    db.refresh(sub)

    ip_address = request.client.host if request.client else None
    log_event(
        db=db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        action="WEBHOOK_CREATE",
        target=str(sub.id),
        ip_address=ip_address,
        user_agent=request.headers.get("user-agent"),
        details={"url": sub.url, "events": sub.events}
    )
    return sub

@router.get("", response_model=List[WebhookResponse])
def list_webhooks(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
) -> Any:
    """
    List configured webhook subscriptions for the tenant organization.
    """
    return db.query(WebhookSubscription).filter(
        WebhookSubscription.organization_id == current_user.organization_id
    ).all()

@router.delete("/{id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_webhook(
    id: uuid.UUID,
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    request: Request
):
    """
    Remove an existing webhook subscription.
    """
    sub = db.query(WebhookSubscription).filter(
        WebhookSubscription.id == id,
        WebhookSubscription.organization_id == current_user.organization_id
    ).first()

    if not sub:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Webhook not found.")

    db.delete(sub)
    db.commit()

    ip_address = request.client.host if request.client else None
    log_event(
        db=db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        action="WEBHOOK_DELETE",
        target=str(id),
        ip_address=ip_address,
        user_agent=request.headers.get("user-agent"),
        details={"deleted_url": sub.url}
    )
