"""
Modelos SQLAlchemy — AuditFabric
"""

import uuid
from datetime import datetime, timezone
from sqlalchemy import (
    Column, String, Text, Boolean, DateTime, Date, Numeric,
    ForeignKey, Integer, ARRAY
)
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.orm import relationship
from database import Base


def utcnow():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    username = Column(String(64), unique=True, nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    hashed_password = Column(Text, nullable=False)
    role = Column(String(32), default="analyst")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    projects = relationship("Project", back_populates="owner")


class Project(Base):
    __tablename__ = "projects"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    name = Column(String(255), nullable=False)
    description = Column(Text)
    client = Column(String(255))
    scope = Column(Text)
    status = Column(String(32), default="active")
    risk_level = Column(String(16), default="medium")
    owner_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    owner = relationship("User", back_populates="projects")
    assets = relationship("Asset", back_populates="project", cascade="all, delete-orphan")
    vulnerabilities = relationship("Vulnerability", back_populates="project", cascade="all, delete-orphan")
    scans = relationship("Scan", back_populates="project", cascade="all, delete-orphan")
    breach_queries = relationship("BreachQuery", back_populates="project", cascade="all, delete-orphan")
    alerts = relationship("Alert", back_populates="project", cascade="all, delete-orphan")
    notes = relationship("Note", back_populates="project", cascade="all, delete-orphan")


class Asset(Base):
    __tablename__ = "assets"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"))
    type = Column(String(32), nullable=False)
    value = Column(String(512), nullable=False)
    tags = Column(ARRAY(String))
    notes = Column(Text)
    owner = Column(String(255))
    criticality = Column(Integer, default=3)
    data_classification = Column(String(32), default="internal")
    location = Column(String(255))
    provider = Column(String(255))
    business_process = Column(String(255))
    dependencies = Column(Text)
    lifecycle_status = Column(String(32), default="active")
    last_reviewed_at = Column(Date)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    project = relationship("Project", back_populates="assets")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"))
    asset_id = Column(UUID(as_uuid=True), ForeignKey("assets.id", ondelete="SET NULL"), nullable=True)
    source_scan_id = Column(UUID(as_uuid=True), ForeignKey("scans.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(512), nullable=False)
    description = Column(Text)
    severity = Column(String(16), nullable=False)
    cvss_score = Column(Numeric(4, 1))
    cve_id = Column(String(32))
    status = Column(String(32), default="open")
    proof = Column(Text)
    remediation = Column(Text)
    risk_likelihood = Column(Integer, default=3)
    risk_impact = Column(Integer, default=3)
    asset_criticality = Column(Integer, default=3)
    exposure_level = Column(String(32), default="external")
    risk_score = Column(Numeric(5, 1))
    risk_level = Column(String(16), default="medium")
    priority = Column(String(16), default="p3")
    remediation_owner = Column(String(255))
    due_date = Column(Date)
    business_impact = Column(Text)
    accepted_reason = Column(Text)
    discovered_at = Column(DateTime(timezone=True), default=utcnow)
    resolved_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    project = relationship("Project", back_populates="vulnerabilities")


class Scan(Base):
    __tablename__ = "scans"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"))
    name = Column(String(255), nullable=False)
    type = Column(String(64), nullable=False)
    target = Column(Text, nullable=False)
    config = Column(JSONB, default=dict)
    status = Column(String(32), default="pending")
    results = Column(JSONB, default=list)
    summary = Column(Text)
    started_at = Column(DateTime(timezone=True), nullable=True)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    project = relationship("Project", back_populates="scans")


class BreachQuery(Base):
    __tablename__ = "breach_queries"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"))
    query_type = Column(String(32), nullable=False)
    query_value = Column(String(512), nullable=False)
    source = Column(String(64), nullable=False)
    results = Column(JSONB, default=list)
    breach_count = Column(Integer, default=0)
    is_pwned = Column(Boolean, default=False)
    queried_at = Column(DateTime(timezone=True), default=utcnow)
    project = relationship("Project", back_populates="breach_queries")


class Alert(Base):
    __tablename__ = "alerts"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"))
    title = Column(String(512), nullable=False)
    message = Column(Text)
    severity = Column(String(16), default="medium")
    status = Column(String(32), default="open")
    source = Column(String(64))
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    project = relationship("Project", back_populates="alerts")


class Note(Base):
    __tablename__ = "notes"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"))
    author_id = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    title = Column(String(512))
    content = Column(Text, nullable=False)
    note_type = Column(String(32), default="general")
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)
    project = relationship("Project", back_populates="notes")


class ScheduledJob(Base):
    __tablename__ = "scheduled_jobs"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    project_id = Column(UUID(as_uuid=True), ForeignKey("projects.id", ondelete="CASCADE"), nullable=True)
    created_by = Column(UUID(as_uuid=True), ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    name = Column(String(255), nullable=False)
    description = Column(Text)
    target_type = Column(String(32), default="domain")
    target_value = Column(Text, nullable=False)
    preset = Column(String(64), default="external_baseline")
    frequency = Column(String(32), default="monthly")
    day_of_month = Column(Integer, default=1)
    day_of_week = Column(Integer, default=1)
    time_of_day = Column(String(5), default="08:00")
    timezone = Column(String(64), default="UTC")
    selected_tools = Column(JSONB, default=list)
    tool_profiles = Column(JSONB, default=dict)
    report_type = Column(String(32), default="full")
    recipient_emails = Column(JSONB, default=list)
    cc_emails = Column(JSONB, default=list)
    bcc_emails = Column(JSONB, default=list)
    enabled = Column(Boolean, default=True)
    send_email = Column(Boolean, default=True)
    attach_pdf = Column(Boolean, default=True)
    subject_template = Column(String(255))
    notes = Column(Text)
    last_run_at = Column(DateTime(timezone=True), nullable=True)
    next_run_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=utcnow)
    updated_at = Column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    project = relationship("Project")
    creator = relationship("User")
    runs = relationship("ScheduledJobRun", back_populates="job", cascade="all, delete-orphan")


class ScheduledJobRun(Base):
    __tablename__ = "scheduled_job_runs"
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    job_id = Column(UUID(as_uuid=True), ForeignKey("scheduled_jobs.id", ondelete="CASCADE"))
    status = Column(String(32), default="pending")
    triggered_by = Column(String(32), default="scheduler")
    started_at = Column(DateTime(timezone=True), default=utcnow)
    completed_at = Column(DateTime(timezone=True), nullable=True)
    target_value = Column(Text)
    tools_requested = Column(JSONB, default=list)
    tools_executed = Column(JSONB, default=list)
    summary = Column(Text)
    pdf_path = Column(Text)
    email_status = Column(String(32), default="not_sent")
    email_to = Column(JSONB, default=list)
    result_data = Column(JSONB, default=dict)
    error = Column(Text)
    created_at = Column(DateTime(timezone=True), default=utcnow)

    job = relationship("ScheduledJob", back_populates="runs")
