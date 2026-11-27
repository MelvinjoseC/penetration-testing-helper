import uuid
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

class MemberInviteRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field("tester", description="admin, tester, viewer")

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: str) -> str:
        valid_roles = {"admin", "tester", "viewer"}
        v_clean = v.strip().lower()
        if v_clean not in valid_roles:
            raise ValueError(f"Invalid role '{v}'. Allowed roles: {', '.join(sorted(valid_roles))}")
        return v_clean

class MemberUpdateRequest(BaseModel):
    role: Optional[str] = Field(None, description="admin, tester, viewer")
    is_active: Optional[bool] = None

    @field_validator("role")
    @classmethod
    def validate_role(cls, v: Optional[str]) -> Optional[str]:
        if v is not None:
            valid_roles = {"admin", "tester", "viewer"}
            v_clean = v.strip().lower()
            if v_clean not in valid_roles:
                raise ValueError(f"Invalid role '{v}'. Allowed roles: {', '.join(sorted(valid_roles))}")
            return v_clean
        return v

class MemberResponse(BaseModel):
    id: uuid.UUID
    email: EmailStr
    role: str
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
