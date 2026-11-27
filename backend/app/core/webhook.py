import hmac
import hashlib
import json
import uuid
import datetime
import logging
from typing import Any, Dict
from sqlalchemy.orm import Session
from app.models.webhook import WebhookSubscription

logger = logging.getLogger("webhooks")

def generate_webhook_secret() -> str:
    return f"whsec_{uuid.uuid4().hex}"

def sign_payload(payload_bytes: bytes, secret: str) -> str:
    """
    Computes standard HMAC-SHA256 signature for webhook payload authenticity.
    """
    mac = hmac.new(secret.encode("utf-8"), msg=payload_bytes, digestmod=hashlib.sha256)
    return f"sha256={mac.hexdigest()}"

def dispatch_webhook_event(
    db: Session,
    organization_id: uuid.UUID,
    event_type: str,
    data: Dict[str, Any]
) -> int:
    """
    Finds active webhook subscribers in the tenant organization subscribed to event_type
    and logs / dispatches the signed payload. Returns number of subscriptions notified.
    """
    subscriptions = db.query(WebhookSubscription).filter(
        WebhookSubscription.organization_id == organization_id,
        WebhookSubscription.is_active == True
    ).all()

    dispatched_count = 0
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()

    for sub in subscriptions:
        if event_type in sub.events or "*" in sub.events:
            payload = {
                "event": event_type,
                "timestamp": now_iso,
                "subscription_id": str(sub.id),
                "data": data
            }
            body = json.dumps(payload, default=str).encode("utf-8")
            signature = sign_payload(body, sub.secret)
            
            logger.info(
                f"Dispatched webhook event '{event_type}' to '{sub.url}' (signature: {signature[:15]}...)"
            )
            dispatched_count += 1

    return dispatched_count
