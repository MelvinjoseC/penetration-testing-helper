import uuid
from typing import List, Any
from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.auth.deps import get_current_user, require_admin
from app.auth.security import get_password_hash
from app.models.user import User, Organization
from app.schemas.organization import MemberInviteRequest, MemberUpdateRequest, MemberResponse
from app.core.audit import log_event

router = APIRouter(prefix="/organizations", tags=["Organizations"])

@router.get("/members", response_model=List[MemberResponse])
def list_organization_members(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user)
) -> Any:
    """
    List all active and invited members within current tenant organization.
    """
    return db.query(User).filter(
        User.organization_id == current_user.organization_id
    ).all()

@router.post("/members", response_model=MemberResponse, status_code=status.HTTP_201_CREATED)
def add_organization_member(
    member_in: MemberInviteRequest,
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    request: Request
) -> Any:
    """
    Add a new team member to current tenant organization.
    """
    # Check duplicate
    existing = db.query(User).filter(User.email == member_in.email).first()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="A user with this email already exists."
        )

    new_user = User(
        email=member_in.email,
        hashed_password=get_password_hash(member_in.password),
        role=member_in.role,
        organization_id=current_user.organization_id,
        is_active=True
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    ip_address = request.client.host if request.client else None
    log_event(
        db=db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        action="MEMBER_ADD",
        target=str(new_user.id),
        ip_address=ip_address,
        user_agent=request.headers.get("user-agent"),
        details={"email": new_user.email, "role": new_user.role}
    )
    return new_user

@router.patch("/members/{user_id}", response_model=MemberResponse)
def update_organization_member(
    user_id: uuid.UUID,
    member_update: MemberUpdateRequest,
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    request: Request
) -> Any:
    """
    Update member role or active status.
    """
    target_user = db.query(User).filter(
        User.id == user_id,
        User.organization_id == current_user.organization_id
    ).first()

    if not target_user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found.")

    if member_update.role is not None:
        target_user.role = member_update.role
    if member_update.is_active is not None:
        target_user.is_active = member_update.is_active

    db.add(target_user)
    db.commit()
    db.refresh(target_user)

    ip_address = request.client.host if request.client else None
    log_event(
        db=db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        action="MEMBER_UPDATE",
        target=str(target_user.id),
        ip_address=ip_address,
        user_agent=request.headers.get("user-agent"),
        details={"new_role": target_user.role, "is_active": target_user.is_active}
    )
    return target_user

@router.delete("/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
def remove_organization_member(
    user_id: uuid.UUID,
    *,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_admin),
    request: Request
):
    """
    Remove or deactivate a team member from the organization.
    """
    if user_id == current_user.id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot remove yourself from organization.")

    target_user = db.query(User).filter(
        User.id == user_id,
        User.organization_id == current_user.organization_id
    ).first()

    if not target_user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found.")

    db.delete(target_user)
    db.commit()

    ip_address = request.client.host if request.client else None
    log_event(
        db=db,
        organization_id=current_user.organization_id,
        user_id=current_user.id,
        action="MEMBER_REMOVE",
        target=str(user_id),
        ip_address=ip_address,
        user_agent=request.headers.get("user-agent"),
        details={"removed_email": target_user.email}
    )
