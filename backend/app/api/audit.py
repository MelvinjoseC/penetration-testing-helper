import uuid
import io
import csv
import json
from typing import List, Any, Optional
from fastapi import APIRouter, Depends, Query, Response, HTTPException, status
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.auth.deps import get_current_user
from app.models.user import User
from app.models.audit import AuditLog
from app.schemas.models import AuditLogResponse

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])

@router.get("/export")
def export_audit_logs(
    format: str = Query("csv", description="Export format: 'csv' or 'json'"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
) -> Response:
    """
    Export immutable audit trail for compliance in CSV or JSON format.
    """
    logs = db.query(AuditLog).filter(
        AuditLog.organization_id == current_user.organization_id
    ).order_by(AuditLog.created_at.desc()).all()

    if format.lower() == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["ID", "Timestamp (UTC)", "User ID", "Action", "Target", "IP Address", "User Agent", "Details"])
        for l in logs:
            writer.writerow([
                str(l.id),
                l.created_at.isoformat() if l.created_at else "",
                str(l.user_id) if l.user_id else "",
                l.action,
                l.target or "",
                l.ip_address or "",
                l.user_agent or "",
                json.dumps(l.details or {})
            ])
        return Response(
            content=output.getvalue(),
            media_type="text/csv",
            headers={"Content-Disposition": "attachment; filename=audit-trail.csv"}
        )
    elif format.lower() == "json":
        data = [
            {
                "id": str(l.id),
                "created_at": l.created_at.isoformat() if l.created_at else "",
                "user_id": str(l.user_id) if l.user_id else None,
                "action": l.action,
                "target": l.target,
                "ip_address": l.ip_address,
                "user_agent": l.user_agent,
                "details": l.details
            }
            for l in logs
        ]
        return Response(
            content=json.dumps(data, indent=2),
            media_type="application/json",
            headers={"Content-Disposition": "attachment; filename=audit-trail.json"}
        )
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported format '{format}'. Supported formats: 'csv', 'json'"
        )

@router.get("", response_model=List[AuditLogResponse])
def list_audit_logs(
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    action: Optional[str] = Query(None, description="Filter by event action (e.g. USER_LOGIN, SCAN_START)"),
    user_id: Optional[uuid.UUID] = Query(None, description="Filter by user UUID"),
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200)
) -> Any:
    """
    Query the immutable audit log for the current tenant organization.
    Supports filtering by action, user ID, and pagination.
    """
    query = db.query(AuditLog).filter(
        AuditLog.organization_id == current_user.organization_id
    )
    if action:
        query = query.filter(AuditLog.action == action)
    if user_id:
        query = query.filter(AuditLog.user_id == user_id)

    logs = query.order_by(AuditLog.created_at.desc()).offset(skip).limit(limit).all()
    return logs
