import uuid
from typing import List, Any, Optional
from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.auth.deps import get_current_user, require_admin, require_operator
from app.models.user import User
from app.models.engagement import Engagement, Scope, Asset
from app.schemas.models import (
    EngagementCreate, EngagementUpdate, EngagementResponse,
    ScopeCreate, ScopeUpdate, ScopeResponse, VerificationRequest
)
from app.core.audit import log_event
from app.core.verification import (
    generate_verification_token, verify_domain_dns, verify_domain_http
)

router = APIRouter(prefix="/engagements", tags=["Engagements"])

@router.post("", response_model=EngagementResponse, status_code=status.HTTP_201_CREATED)
def create_engagement(
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
    engagement_in: EngagementCreate,
    request: Request
):
    """
    Create a new security engagement under the current user's organization scope.
    """
    engagement = Engagement(
        organization_id=current_user.organization_id,
        name=engagement_in.name,
        company=engagement_in.company,
        description=engagement_in.description,
        authorization_reference=engagement_in.authorization_reference,
        tags=engagement_in.tags or [],
        start_date=engagement_in.start_date,
        end_date=engagement_in.end_date,
        created_by_id=current_user.id,
        status="active"
    )
    db.add(engagement)
    db.commit()
    db.refresh(engagement)
    
    # Audit log
    ip_address = request.client.host if request.client else None
    log_event(
        db=db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        action="ENGAGEMENT_CREATE",
        target=str(engagement.id),
        ip_address=ip_address,
        user_agent=request.headers.get("user-agent"),
        details={"name": engagement.name, "company": engagement.company}
    )
    return engagement

@router.get("", response_model=List[EngagementResponse])
def list_engagements(
    tag: Optional[str] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
) -> Any:
    """
    List all active engagements for the tenant organization, optionally filtered by tag.
    """
    query = db.query(Engagement).filter(
        Engagement.organization_id == current_user.organization_id
    )
    engagements = query.all()
    if tag:
        engagements = [e for e in engagements if e.tags and tag in e.tags]
    return engagements
    return engagements

@router.get("/{id}", response_model=EngagementResponse)
def get_engagement(
    id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
) -> Any:
    """
    Retrieve details of a specific engagement.
    """
    engagement = db.query(Engagement).filter(
        Engagement.id == id,
        Engagement.organization_id == current_user.organization_id
    ).first()
    if not engagement:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Engagement not found."
        )
    return engagement

@router.patch("/{id}", response_model=EngagementResponse)
def update_engagement(
    id: uuid.UUID,
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
    engagement_in: EngagementUpdate,
    request: Request
) -> Any:
    """
    Update engagement details, scope parameters, or status (active/archived/completed).
    """
    engagement = db.query(Engagement).filter(
        Engagement.id == id,
        Engagement.organization_id == current_user.organization_id
    ).first()
    if not engagement:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Engagement not found."
        )

    changes = {}
    if engagement_in.name is not None and engagement_in.name != engagement.name:
        changes["old_name"] = engagement.name
        changes["new_name"] = engagement_in.name
        engagement.name = engagement_in.name

    if engagement_in.company is not None and engagement_in.company != engagement.company:
        changes["old_company"] = engagement.company
        changes["new_company"] = engagement_in.company
        engagement.company = engagement_in.company

    if engagement_in.description is not None:
        engagement.description = engagement_in.description
        changes["description_updated"] = True

    if engagement_in.authorization_reference is not None and engagement_in.authorization_reference != engagement.authorization_reference:
        changes["old_auth_ref"] = engagement.authorization_reference
        changes["new_auth_ref"] = engagement_in.authorization_reference
        engagement.authorization_reference = engagement_in.authorization_reference

    if engagement_in.status is not None and engagement_in.status != engagement.status:
        changes["old_status"] = engagement.status
        changes["new_status"] = engagement_in.status
        engagement.status = engagement_in.status

    if engagement_in.start_date is not None:
        engagement.start_date = engagement_in.start_date
        changes["start_date_updated"] = True

    if engagement_in.end_date is not None:
        engagement.end_date = engagement_in.end_date
        changes["end_date_updated"] = True

    if changes:
        db.add(engagement)
        db.commit()
        db.refresh(engagement)

        ip_address = request.client.host if request.client else None
        log_event(
            db=db,
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="ENGAGEMENT_UPDATE",
            target=str(engagement.id),
            ip_address=ip_address,
            user_agent=request.headers.get("user-agent"),
            details=changes
        )

    return engagement

@router.delete("/{id}")
def delete_engagement(
    id: uuid.UUID,
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    request: Request
) -> Any:
    """
    Delete an engagement and all its associated scoping rules, scans, and findings.
    """
    engagement = db.query(Engagement).filter(
        Engagement.id == id,
        Engagement.organization_id == current_user.organization_id
    ).first()
    if not engagement:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Engagement not found."
        )

    details = {
        "name": engagement.name,
        "company": engagement.company,
        "authorization_reference": engagement.authorization_reference
    }

    db.delete(engagement)
    db.commit()

    ip_address = request.client.host if request.client else None
    log_event(
        db=db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        action="ENGAGEMENT_DELETE",
        target=str(id),
        ip_address=ip_address,
        user_agent=request.headers.get("user-agent"),
        details=details
    )

    return {"status": "success", "message": "Engagement deleted successfully."}

@router.post("/{id}/scope", response_model=ScopeResponse, status_code=status.HTTP_201_CREATED)
def add_scope_rule(
    id: uuid.UUID,
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
    scope_in: ScopeCreate,
    request: Request
) -> Any:
    """
    Add a scan target scope inclusion or exclusion pattern to an engagement.
    """
    engagement = db.query(Engagement).filter(
        Engagement.id == id,
        Engagement.organization_id == current_user.organization_id
    ).first()
    if not engagement:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Engagement not found."
        )
        
    scope = Scope(
        engagement_id=engagement.id,
        type=scope_in.type,
        pattern=scope_in.pattern,
        is_excluded=scope_in.is_excluded
    )
    db.add(scope)
    db.commit()
    db.refresh(scope)
    
    # Audit log
    ip_address = request.client.host if request.client else None
    log_event(
        db=db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        action="SCOPE_ADD",
        target=str(scope.id),
        ip_address=ip_address,
        user_agent=request.headers.get("user-agent"),
        details={
            "engagement_id": str(engagement.id),
            "type": scope.type,
            "pattern": scope.pattern,
            "is_excluded": scope.is_excluded
        }
    )
    return scope

@router.get("/{id}/scope", response_model=List[ScopeResponse])
def get_scope_rules(
    id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
) -> Any:
    """
    List all scope rules configured for the engagement.
    """
    engagement = db.query(Engagement).filter(
        Engagement.id == id,
        Engagement.organization_id == current_user.organization_id
    ).first()
    if not engagement:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Engagement not found."
        )
    return engagement.scopes

@router.put("/{id}/scope/{scope_id}", response_model=ScopeResponse)
def update_scope_rule(
    id: uuid.UUID,
    scope_id: uuid.UUID,
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
    scope_in: ScopeUpdate,
    request: Request
) -> Any:
    """
    Update an existing scope rule for an engagement.
    """
    engagement = db.query(Engagement).filter(
        Engagement.id == id,
        Engagement.organization_id == current_user.organization_id
    ).first()
    if not engagement:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Engagement not found."
        )

    scope = db.query(Scope).filter(
        Scope.id == scope_id,
        Scope.engagement_id == engagement.id
    ).first()
    if not scope:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scope rule not found."
        )

    changes = {}
    if scope_in.type is not None and scope_in.type != scope.type:
        changes["old_type"] = scope.type
        changes["new_type"] = scope_in.type
        scope.type = scope_in.type

    if scope_in.pattern is not None and scope_in.pattern != scope.pattern:
        changes["old_pattern"] = scope.pattern
        changes["new_pattern"] = scope_in.pattern
        scope.pattern = scope_in.pattern

    if scope_in.is_excluded is not None and scope_in.is_excluded != scope.is_excluded:
        changes["old_is_excluded"] = scope.is_excluded
        changes["new_is_excluded"] = scope_in.is_excluded
        scope.is_excluded = scope_in.is_excluded

    if changes:
        db.add(scope)
        db.commit()
        db.refresh(scope)

        ip_address = request.client.host if request.client else None
        log_event(
            db=db,
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="SCOPE_UPDATE",
            target=str(scope.id),
            ip_address=ip_address,
            user_agent=request.headers.get("user-agent"),
            details=changes
        )

    return scope

@router.delete("/{id}/scope/{scope_id}")
def delete_scope_rule(
    id: uuid.UUID,
    scope_id: uuid.UUID,
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
    request: Request
) -> Any:
    """
    Delete a scope rule from an engagement.
    """
    engagement = db.query(Engagement).filter(
        Engagement.id == id,
        Engagement.organization_id == current_user.organization_id
    ).first()
    if not engagement:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Engagement not found."
        )

    scope = db.query(Scope).filter(
        Scope.id == scope_id,
        Scope.engagement_id == engagement.id
    ).first()
    if not scope:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Scope rule not found."
        )

    rule_details = {
        "engagement_id": str(engagement.id),
        "type": scope.type,
        "pattern": scope.pattern,
        "is_excluded": scope.is_excluded
    }
    db.delete(scope)
    db.commit()

    ip_address = request.client.host if request.client else None
    log_event(
        db=db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        action="SCOPE_DELETE",
        target=str(scope_id),
        ip_address=ip_address,
        user_agent=request.headers.get("user-agent"),
        details=rule_details
    )

    return {"status": "success", "message": "Scope rule deleted successfully."}

@router.post("/{id}/verify")
def verify_engagement_target(
    id: uuid.UUID,
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_operator),
    domain: str,
    verify_in: VerificationRequest,
    request: Request
) -> Any:
    """
    Verifies domain ownership and validates authorization.
    """
    engagement = db.query(Engagement).filter(
        Engagement.id == id,
        Engagement.organization_id == current_user.organization_id
    ).first()
    if not engagement:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Engagement not found."
        )

    token = generate_verification_token(engagement.id)
    ip_address = request.client.host if request.client else None
    user_agent = request.headers.get("user-agent")

    verified = False
    
    # Check verification method
    if verify_in.method == "dns":
        verified = verify_domain_dns(domain, token)
    elif verify_in.method == "http":
        verified = verify_domain_http(domain, token)
    elif verify_in.method == "manual":
        # Only administrators can override manually
        if current_user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only administrative users can perform manual overrides."
            )
        if not verify_in.manual_override_reference:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Manual override requires a document/ticket reference."
            )
        verified = True
    else:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid verification method specified."
        )

    if verified:
        engagement.is_verified = True
        db.add(engagement)
        db.commit()
        
        # Log audit entry
        log_event(
            db=db,
            organization_id=current_user.organization_id,
            user_id=current_user.id,
            action="ENGAGEMENT_VERIFY",
            target=str(engagement.id),
            ip_address=ip_address,
            user_agent=user_agent,
            details={
                "domain": domain,
                "method": verify_in.method,
                "reference": verify_in.manual_override_reference
            }
        )
        return {
            "status": "success",
            "message": "Domain authorization successfully verified.",
            "is_verified": True
        }
        
    return {
        "status": "failed",
        "message": f"Verification failed. Please add verification token: '{token}' to {domain}.",
        "is_verified": False
    }

@router.get("/{id}/token")
def get_verification_token(
    id: uuid.UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
) -> Any:
    """
    Retrieve the expected domain verification token for the engagement.
    """
    engagement = db.query(Engagement).filter(
        Engagement.id == id,
        Engagement.organization_id == current_user.organization_id
    ).first()
    if not engagement:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Engagement not found."
        )
    token = generate_verification_token(engagement.id)
    return {
        "token": token,
        "dns_host": f"_security-verification",
        "http_path": "/.well-known/security-verification.txt"
    }
