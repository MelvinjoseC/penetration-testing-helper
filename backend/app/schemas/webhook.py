import uuid
from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict, Field

class WebhookCreate(BaseModel):
    url: str = Field(..., min_length=5, max_length=2048, description="Target HTTPS webhook destination URL")
    events: List[str] = Field(default_factory=lambda: ["*"], description="Subscribed event types")
    description: Optional[str] = Field(None, max_length=500)

class WebhookResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    url: str
    secret: str
    events: List[str]
    is_active: bool
    description: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
