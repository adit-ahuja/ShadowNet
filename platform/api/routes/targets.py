import uuid
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, HttpUrl
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from core.database import get_db
from core.models import Target, ScanSchedule

router = APIRouter()


class TargetCreate(BaseModel):
    url: str
    name: Optional[str] = None
    github_repo: Optional[str] = None
    github_branch: str = "main"
    fail_on_severity: str = "high"
    schedule_enabled: bool = False
    schedule_cron: Optional[str] = None


class TargetResponse(BaseModel):
    id: uuid.UUID
    url: str
    name: Optional[str]
    github_repo: Optional[str]
    github_branch: Optional[str]
    fail_on_severity: str
    schedule_enabled: bool

    class Config:
        from_attributes = True


@router.post("/", response_model=TargetResponse, status_code=201)
async def create_target(body: TargetCreate, db: AsyncSession = Depends(get_db)):
    target = Target(
        url=str(body.url),
        name=body.name,
        github_repo=body.github_repo,
        github_branch=body.github_branch,
        fail_on_severity=body.fail_on_severity,
        schedule_enabled=body.schedule_enabled,
        schedule_cron=body.schedule_cron,
    )
    db.add(target)
    await db.flush()

    if body.schedule_enabled and body.schedule_cron:
        schedule = ScanSchedule(
            target_id=target.id,
            cron_expr=body.schedule_cron,
            enabled=True,
        )
        db.add(schedule)

    return target


@router.get("/", response_model=list[TargetResponse])
async def list_targets(db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Target))
    return list(result.scalars().all())


@router.get("/{target_id}", response_model=TargetResponse)
async def get_target(target_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Target).where(Target.id == target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(404, "Target not found")
    return target


@router.delete("/{target_id}", status_code=204)
async def delete_target(target_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Target).where(Target.id == target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(404, "Target not found")
    await db.delete(target)
