import pytest
import uuid
from app.models.user import Organization
from app.models.webhook import WebhookSubscription
from app.core.webhook import sign_payload, dispatch_webhook_event, generate_webhook_secret

def test_sign_payload():
    secret = "my_webhook_secret_key"
    payload = b'{"hello": "world"}'
    sig1 = sign_payload(payload, secret)
    sig2 = sign_payload(payload, secret)
    assert sig1 == sig2
    assert sig1.startswith("sha256=")

def test_dispatch_webhook_event(db):
    org = Organization(name="Webhook Test Org")
    db.add(org)
    db.commit()

    secret = generate_webhook_secret()
    sub1 = WebhookSubscription(
        organization_id=org.id,
        url="https://hooks.example.com/alerts",
        secret=secret,
        events=["finding.created", "scan.completed"],
        is_active=True
    )
    sub2 = WebhookSubscription(
        organization_id=org.id,
        url="https://hooks.example.com/other",
        secret=secret,
        events=["scan.failed"],
        is_active=True
    )
    db.add_all([sub1, sub2])
    db.commit()

    # Dispatch "scan.completed"
    count = dispatch_webhook_event(db, org.id, "scan.completed", {"scan_id": "123"})
    assert count == 1

    # Dispatch "scan.failed"
    count2 = dispatch_webhook_event(db, org.id, "scan.failed", {"scan_id": "123"})
    assert count2 == 1
