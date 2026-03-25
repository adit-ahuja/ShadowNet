import uuid
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from core.database import get_db
from core.models import WebhookSubscription

router = APIRouter()


class WebhookCreate(BaseModel):
    target_id: uuid.UUID
    url: str
    provider: str = "generic"   # slack | pagerduty | jira | generic
    min_severity: str = "high"
    secret: Optional[str] = None


class WebhookResponse(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    url: str
    provider: str
    min_severity: str
    enabled: bool

    class Config:
        from_attributes = True


@router.post("/", response_model=WebhookResponse, status_code=201)
async def create_webhook(body: WebhookCreate, db: AsyncSession = Depends(get_db)):
    sub = WebhookSubscription(
        target_id=body.target_id,
        url=body.url,
        provider=body.provider,
        min_severity=body.min_severity,
        secret=body.secret,
    )
    db.add(sub)
    await db.flush()
    return sub


@router.get("/", response_model=list[WebhookResponse])
async def list_webhooks(
    target_id: Optional[uuid.UUID] = None,
    db: AsyncSession = Depends(get_db),
):
    q = select(WebhookSubscription)
    if target_id:
        q = q.where(WebhookSubscription.target_id == target_id)
    result = await db.execute(q)
    return list(result.scalars().all())


@router.delete("/{webhook_id}", status_code=204)
async def delete_webhook(webhook_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(WebhookSubscription).where(WebhookSubscription.id == webhook_id)
    )
    sub = result.scalar_one_or_none()
    if not sub:
        raise HTTPException(404, "Webhook not found")
    await db.delete(sub)
