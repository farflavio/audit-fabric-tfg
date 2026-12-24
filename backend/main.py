"""AuditFabric — Backend Principal v2.1"""
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, JSONResponse
from sqlalchemy import select, text

from database import engine, Base, AsyncSessionLocal
from models import User
from auth import hash_password
from config import required_secret
from routers import (
    auth, projects, vulnerabilities, scans,
    breach, alerts, notes, assets, ai_router,
    tools, frameworks, results, audit
)
from routers import automation as automation_router
from routers import settings as settings_router
from routers import reports as reports_router
from routers import users as users_router
from routers import ioc as ioc_router
from routers import cve as cve_router
from routers import roe as roe_router
from routers import proof as proof_router
from routers import action_plans as action_plans_router
from routers import governance as governance_router
from routers import security_program as security_program_router
from routers import enterprise as enterprise_router
from routers import backup_recovery as backup_recovery_router


async def create_default_admin():
    async with AsyncSessionLocal() as db:
        result = await db.execute(select(User).where(User.username == "admin"))
        if not result.scalar_one_or_none():
            admin = User(
                username="admin",
                email="admin@auditfabric.local",
                hashed_password=hash_password(required_secret("ADMIN_INITIAL_PASSWORD")),
                role="admin",
                is_active=True,
            )
            db.add(admin)
            await db.commit()
            print("✓ Usuario admin creado")


async def run_migrations():
    """Migraciones suaves — agrega tablas/columnas nuevas sin romper las existentes."""
    async with AsyncSessionLocal() as db:
        migrations = [
            'CREATE EXTENSION IF NOT EXISTS "uuid-ossp"',
            'CREATE EXTENSION IF NOT EXISTS "pgcrypto"',
            # Limpieza de triggers heredados previos al esquema audit_trace_links.
            "DROP TRIGGER IF EXISTS trg_auditfabric_tp3_scan_evidence ON scans",
            "DROP TRIGGER IF EXISTS trg_auditfabric_tp3_trace_finding_after ON vulnerabilities",
            "DROP FUNCTION IF EXISTS auditfabric_tp3_scan_evidence()",
            "DROP FUNCTION IF EXISTS auditfabric_tp3_trace_finding()",
            # Columnas nuevas en users
            "ALTER TABLE scheduled_jobs ADD COLUMN IF NOT EXISTS tool_profiles JSONB DEFAULT '{}'",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login TIMESTAMPTZ",
            "ALTER TABLE users ADD COLUMN IF NOT EXISTS full_name VARCHAR(255)",
            # Risk prioritization fields on vulnerabilities
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS risk_likelihood INTEGER DEFAULT 3",
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS risk_impact INTEGER DEFAULT 3",
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS asset_criticality INTEGER DEFAULT 3",
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS exposure_level VARCHAR(32) DEFAULT 'external'",
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS risk_score NUMERIC(5,1)",
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS risk_level VARCHAR(16) DEFAULT 'medium'",
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS priority VARCHAR(16) DEFAULT 'p3'",
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS remediation_owner VARCHAR(255)",
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS due_date DATE",
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS business_impact TEXT",
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS accepted_reason TEXT",
            "ALTER TABLE vulnerabilities ADD COLUMN IF NOT EXISTS source_scan_id UUID REFERENCES scans(id) ON DELETE SET NULL",
            "CREATE INDEX IF NOT EXISTS idx_vulnerabilities_source_scan ON vulnerabilities(source_scan_id)",
            "ALTER TABLE assets ADD COLUMN IF NOT EXISTS owner VARCHAR(255)",
            "ALTER TABLE assets ADD COLUMN IF NOT EXISTS criticality INTEGER DEFAULT 3",
            "ALTER TABLE assets ADD COLUMN IF NOT EXISTS data_classification VARCHAR(32) DEFAULT 'internal'",
            "ALTER TABLE assets ADD COLUMN IF NOT EXISTS location VARCHAR(255)",
            "ALTER TABLE assets ADD COLUMN IF NOT EXISTS provider VARCHAR(255)",
            "ALTER TABLE assets ADD COLUMN IF NOT EXISTS business_process VARCHAR(255)",
            "ALTER TABLE assets ADD COLUMN IF NOT EXISTS dependencies TEXT",
            "ALTER TABLE assets ADD COLUMN IF NOT EXISTS lifecycle_status VARCHAR(32) DEFAULT 'active'",
            "ALTER TABLE assets ADD COLUMN IF NOT EXISTS last_reviewed_at DATE",
            # Settings table
            """CREATE TABLE IF NOT EXISTS settings (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                key VARCHAR(128) UNIQUE NOT NULL,
                value TEXT,
                description TEXT,
                category VARCHAR(64) DEFAULT 'general',
                is_secret BOOLEAN DEFAULT FALSE,
                updated_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS action_plans (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                title VARCHAR(255) NOT NULL, incident_type VARCHAR(64) DEFAULT 'security_incident', objective TEXT,
                status VARCHAR(32) DEFAULT 'draft', priority VARCHAR(16) DEFAULT 'high', owner VARCHAR(255), due_date DATE,
                created_by UUID REFERENCES users(id), created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS action_items (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), plan_id UUID NOT NULL REFERENCES action_plans(id) ON DELETE CASCADE,
                position INTEGER DEFAULT 0, title VARCHAR(255) NOT NULL, description TEXT, category VARCHAR(32) DEFAULT 'prevention',
                status VARCHAR(32) DEFAULT 'pending', priority VARCHAR(16) DEFAULT 'medium', owner VARCHAR(255), due_date DATE,
                recommendation TEXT, acceptance_criteria TEXT, source_document TEXT, evidence_required BOOLEAN DEFAULT TRUE,
                evidence_text TEXT, completed_at TIMESTAMPTZ, created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            "ALTER TABLE action_items ADD COLUMN IF NOT EXISTS source_url TEXT",
            "ALTER TABLE action_items ADD COLUMN IF NOT EXISTS source_section VARCHAR(255)",
            "ALTER TABLE action_items ADD COLUMN IF NOT EXISTS dependency_ids JSONB DEFAULT '[]'",
            "ALTER TABLE action_items ADD COLUMN IF NOT EXISTS blocked_reason TEXT",
            "ALTER TABLE action_items ADD COLUMN IF NOT EXISTS validation_status VARCHAR(32) DEFAULT 'not_required'",
            "ALTER TABLE action_items ADD COLUMN IF NOT EXISTS completion_evidence TEXT",
            "ALTER TABLE action_items ADD COLUMN IF NOT EXISTS completed_by UUID REFERENCES users(id) ON DELETE SET NULL",
            "ALTER TABLE action_items ADD COLUMN IF NOT EXISTS validated_by UUID REFERENCES users(id) ON DELETE SET NULL",
            "ALTER TABLE action_items ADD COLUMN IF NOT EXISTS validated_at TIMESTAMPTZ",
            """CREATE TABLE IF NOT EXISTS action_sections (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), plan_id UUID NOT NULL REFERENCES action_plans(id) ON DELETE CASCADE,
                position INTEGER DEFAULT 0, title VARCHAR(255) NOT NULL, purpose TEXT, guidance TEXT,
                status VARCHAR(32) DEFAULT 'pending', created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            "ALTER TABLE action_plans ADD COLUMN IF NOT EXISTS framework_id VARCHAR(64)",
            "ALTER TABLE action_plans ADD COLUMN IF NOT EXISTS framework_title VARCHAR(255)",
            "ALTER TABLE action_plans ADD COLUMN IF NOT EXISTS plan_type VARCHAR(32) DEFAULT 'remediation'",
            "ALTER TABLE action_plans ADD COLUMN IF NOT EXISTS approval_status VARCHAR(32) DEFAULT 'draft'",
            "ALTER TABLE action_plans ADD COLUMN IF NOT EXISTS approved_by UUID REFERENCES users(id) ON DELETE SET NULL",
            "ALTER TABLE action_plans ADD COLUMN IF NOT EXISTS approved_at TIMESTAMPTZ",
            """CREATE TABLE IF NOT EXISTS action_attachments (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), plan_id UUID NOT NULL REFERENCES action_plans(id) ON DELETE CASCADE,
                source_type VARCHAR(32) NOT NULL, source_id UUID NOT NULL, label VARCHAR(255), created_by UUID REFERENCES users(id), created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS action_documents (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), plan_id UUID NOT NULL REFERENCES action_plans(id) ON DELETE CASCADE,
                action_item_id UUID REFERENCES action_items(id) ON DELETE SET NULL, name VARCHAR(255) NOT NULL,
                document_type VARCHAR(64) DEFAULT 'incident_record', description TEXT, content TEXT NOT NULL DEFAULT '',
                reference_url TEXT, sha256 VARCHAR(64), created_by UUID REFERENCES users(id), created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS action_document_versions (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), document_id UUID NOT NULL REFERENCES action_documents(id) ON DELETE CASCADE,
                name VARCHAR(255), content TEXT NOT NULL DEFAULT '', reference_url TEXT, sha256 VARCHAR(64),
                created_by UUID REFERENCES users(id), created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS action_plan_events (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), plan_id UUID NOT NULL REFERENCES action_plans(id) ON DELETE CASCADE,
                action_item_id UUID REFERENCES action_items(id) ON DELETE SET NULL, event_type VARCHAR(64) NOT NULL,
                message TEXT NOT NULL, metadata JSONB DEFAULT '{}', created_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            "CREATE INDEX IF NOT EXISTS idx_action_events_plan ON action_plan_events(plan_id, created_at DESC)",
            """CREATE TABLE IF NOT EXISTS governance_policies (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                framework VARCHAR(64) NOT NULL, policy_type VARCHAR(64) NOT NULL, policy_mode VARCHAR(32) DEFAULT 'recommended',
                title VARCHAR(512) NOT NULL, content TEXT NOT NULL, sha256 VARCHAR(64) NOT NULL, status VARCHAR(32) DEFAULT 'draft',
                version INTEGER DEFAULT 1, owner VARCHAR(255), approver VARCHAR(255), review_date DATE,
                approved_by UUID REFERENCES users(id) ON DELETE SET NULL, approved_at TIMESTAMPTZ,
                created_by UUID REFERENCES users(id) ON DELETE SET NULL, created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS governance_policy_versions (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), policy_id UUID NOT NULL REFERENCES governance_policies(id) ON DELETE CASCADE,
                version INTEGER NOT NULL, title VARCHAR(512), content TEXT NOT NULL, sha256 VARCHAR(64), status VARCHAR(32),
                created_by UUID REFERENCES users(id) ON DELETE SET NULL, created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            "CREATE INDEX IF NOT EXISTS idx_governance_policies_project ON governance_policies(project_id,updated_at DESC)",
            """CREATE TABLE IF NOT EXISTS soa_controls (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                framework VARCHAR(64) NOT NULL DEFAULT 'iso27001', control_code VARCHAR(64) NOT NULL, control_name TEXT NOT NULL,
                applicable BOOLEAN DEFAULT TRUE, justification TEXT, implementation_status VARCHAR(32) DEFAULT 'not_assessed',
                owner VARCHAR(255), evidence TEXT, due_date DATE, updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW(), UNIQUE(project_id,framework,control_code)
            )""",
            "CREATE INDEX IF NOT EXISTS idx_soa_project ON soa_controls(project_id,framework)",
            """CREATE TABLE IF NOT EXISTS risk_quick_assessments (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                organization_profile JSONB NOT NULL DEFAULT '{}', answers JSONB NOT NULL DEFAULT '{}', result JSONB NOT NULL DEFAULT '{}',
                status VARCHAR(32) DEFAULT 'completed', created_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            "CREATE INDEX IF NOT EXISTS idx_quick_risk_project ON risk_quick_assessments(project_id,created_at DESC)",
            """CREATE TABLE IF NOT EXISTS security_programs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), project_id UUID NOT NULL UNIQUE REFERENCES projects(id) ON DELETE CASCADE,
                organization_name VARCHAR(255) NOT NULL, scope_description TEXT, framework VARCHAR(64) NOT NULL DEFAULT 'cis',
                target_maturity VARCHAR(32) DEFAULT 'baseline', target_date DATE, owner VARCHAR(255), sponsor VARCHAR(255),
                status VARCHAR(32) DEFAULT 'active', profile JSONB NOT NULL DEFAULT '{}', created_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS security_program_tasks (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), program_id UUID NOT NULL REFERENCES security_programs(id) ON DELETE CASCADE,
                task_key VARCHAR(96) NOT NULL, phase INTEGER NOT NULL, position INTEGER DEFAULT 0, title VARCHAR(255) NOT NULL,
                purpose TEXT, guidance TEXT, priority VARCHAR(16) DEFAULT 'medium', status VARCHAR(32) DEFAULT 'pending',
                owner VARCHAR(255), due_date DATE, evidence_required TEXT, evidence_text TEXT, acceptance_criteria TEXT,
                source TEXT, control_refs TEXT, route VARCHAR(255), audience VARCHAR(32) DEFAULT 'internal', abbreviations JSONB DEFAULT '[]',
                notes TEXT, exception_reason TEXT, residual_risk TEXT, approved_by_name VARCHAR(255), completed_at TIMESTAMPTZ,
                completed_by UUID REFERENCES users(id) ON DELETE SET NULL, created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW(),
                UNIQUE(program_id,task_key)
            )""",
            "CREATE INDEX IF NOT EXISTS idx_security_program_tasks ON security_program_tasks(program_id,phase,position)",
            """CREATE TABLE IF NOT EXISTS enterprise_risks (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                program_id UUID REFERENCES security_programs(id) ON DELETE CASCADE, title VARCHAR(255) NOT NULL, category VARCHAR(64) DEFAULT 'operational',
                scenario TEXT NOT NULL, affected_assets TEXT, existing_controls TEXT, inherent_likelihood INTEGER NOT NULL DEFAULT 3,
                inherent_impact INTEGER NOT NULL DEFAULT 3, treatment VARCHAR(32) DEFAULT 'mitigate', treatment_plan TEXT,
                residual_likelihood INTEGER NOT NULL DEFAULT 2, residual_impact INTEGER NOT NULL DEFAULT 2, owner VARCHAR(255),
                due_date DATE, review_date DATE, status VARCHAR(32) DEFAULT 'identified', evidence TEXT, acceptance_reason TEXT,
                accepted_by_name VARCHAR(255), framework_refs TEXT, created_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW(),
                CHECK(inherent_likelihood BETWEEN 1 AND 5), CHECK(inherent_impact BETWEEN 1 AND 5),
                CHECK(residual_likelihood BETWEEN 1 AND 5), CHECK(residual_impact BETWEEN 1 AND 5)
            )""",
            "CREATE INDEX IF NOT EXISTS idx_enterprise_risks_project ON enterprise_risks(project_id,updated_at DESC)",
            """CREATE TABLE IF NOT EXISTS risk_links (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), risk_id UUID NOT NULL REFERENCES enterprise_risks(id) ON DELETE CASCADE,
                link_type VARCHAR(32) NOT NULL, link_id UUID, label VARCHAR(512) NOT NULL, reference TEXT,
                created_by UUID REFERENCES users(id) ON DELETE SET NULL, created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS risk_history (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), risk_id UUID NOT NULL REFERENCES enterprise_risks(id) ON DELETE CASCADE,
                version INTEGER NOT NULL, snapshot JSONB NOT NULL, change_note TEXT, changed_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS security_suppliers (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                name VARCHAR(255) NOT NULL, service TEXT NOT NULL, owner VARCHAR(255), criticality INTEGER DEFAULT 3,
                data_access TEXT, system_access TEXT, contract_expiry DATE, last_assessment DATE, next_review DATE,
                security_score INTEGER DEFAULT 50, status VARCHAR(32) DEFAULT 'pending', requirements TEXT, evidence TEXT,
                exit_plan TEXT, incident_contact VARCHAR(255), created_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS culture_activities (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                activity_type VARCHAR(32) NOT NULL, title VARCHAR(255) NOT NULL, audience VARCHAR(255), scheduled_date DATE,
                completed_date DATE, owner VARCHAR(255), participants_expected INTEGER DEFAULT 0, participants_completed INTEGER DEFAULT 0,
                score NUMERIC(5,1), status VARCHAR(32) DEFAULT 'planned', policy_reference TEXT, evidence TEXT, lessons TEXT,
                followup_actions TEXT, created_by UUID REFERENCES users(id) ON DELETE SET NULL,
                created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS executive_reviews (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                review_date DATE NOT NULL, period VARCHAR(32) NOT NULL, attendees TEXT, summary TEXT, decisions TEXT,
                accepted_risks TEXT, resources_approved TEXT, next_review DATE, evidence TEXT,
                created_by UUID REFERENCES users(id) ON DELETE SET NULL, created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            "ALTER TABLE executive_reviews ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ DEFAULT NOW()",
            # IOCs
            """CREATE TABLE IF NOT EXISTS iocs (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
                type VARCHAR(32) NOT NULL,
                value TEXT NOT NULL,
                description TEXT,
                severity VARCHAR(16) DEFAULT 'medium',
                confidence INTEGER DEFAULT 50,
                tags TEXT[],
                source VARCHAR(128),
                tlp VARCHAR(16) DEFAULT 'amber',
                is_active BOOLEAN DEFAULT TRUE,
                first_seen TIMESTAMPTZ DEFAULT NOW(),
                last_seen TIMESTAMPTZ DEFAULT NOW(),
                created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            # CVE cache
            """CREATE TABLE IF NOT EXISTS cve_lookups (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                cve_id VARCHAR(32) UNIQUE NOT NULL,
                description TEXT,
                cvss_v3 NUMERIC(4,1),
                cvss_v2 NUMERIC(4,1),
                severity VARCHAR(16),
                published_date DATE,
                modified_date DATE,
                references TEXT[],
                data JSONB DEFAULT '{}',
                cached_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            # Evidences
            """CREATE TABLE IF NOT EXISTS evidences (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
                vuln_id UUID REFERENCES vulnerabilities(id) ON DELETE CASCADE,
                filename VARCHAR(512) NOT NULL,
                description TEXT,
                evidence_type VARCHAR(32) DEFAULT 'screenshot',
                data TEXT,
                size_bytes INTEGER,
                uploaded_by UUID REFERENCES users(id),
                created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS rules_of_engagement (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                project_id UUID REFERENCES projects(id) ON DELETE CASCADE UNIQUE,
                start_date DATE,
                end_date DATE,
                testing_hours VARCHAR(128),
                excluded_ips TEXT,
                excluded_paths TEXT,
                max_request_rate INTEGER DEFAULT 100,
                emergency_contact VARCHAR(255),
                authorization_letter TEXT,
                methodology VARCHAR(64) DEFAULT 'PTES',
                pentest_type VARCHAR(32) DEFAULT 'blackbox',
                notes TEXT,
                signed_by VARCHAR(255),
                created_at TIMESTAMPTZ DEFAULT NOW(),
                updated_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            # Rules of Engagement
            # Retests
            """CREATE TABLE IF NOT EXISTS retests (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                vuln_id UUID REFERENCES vulnerabilities(id) ON DELETE CASCADE,
                project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
                requested_by UUID REFERENCES users(id),
                tested_by UUID REFERENCES users(id),
                status VARCHAR(32) DEFAULT 'pending',
                scheduled_date DATE,
                completed_date DATE,
                notes TEXT,
                created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            # Detection rules
            """CREATE TABLE IF NOT EXISTS detection_rules (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
                vuln_id UUID REFERENCES vulnerabilities(id) ON DELETE SET NULL,
                rule_type VARCHAR(32) NOT NULL,
                title VARCHAR(512) NOT NULL,
                content TEXT NOT NULL,
                description TEXT,
                mitre_technique VARCHAR(32),
                severity VARCHAR(16) DEFAULT 'medium',
                generated_by VARCHAR(32) DEFAULT 'ai',
                created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            # Proof Engine
            """CREATE TABLE IF NOT EXISTS proof_validations (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                vulnerability_id UUID REFERENCES vulnerabilities(id) ON DELETE SET NULL,
                title VARCHAR(512) NOT NULL, claim TEXT NOT NULL, target VARCHAR(1024) NOT NULL,
                validation_level VARCHAR(8) NOT NULL DEFAULT 'v0', confidence VARCHAR(16) NOT NULL DEFAULT 'low',
                status VARCHAR(32) NOT NULL DEFAULT 'candidate', source VARCHAR(128), recipe_id VARCHAR(128),
                expected_result TEXT, observed_result TEXT, limitations TEXT, reproduction TEXT, safe_stop_reason TEXT,
                metadata JSONB DEFAULT '{}', created_by UUID REFERENCES users(id) ON DELETE SET NULL,
                reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL, reviewed_at TIMESTAMPTZ,
                created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW(),
                CHECK (validation_level IN ('v0','v1','v2','v3','v4')),
                CHECK (status IN ('candidate','in_progress','review','validated','rejected'))
            )""",
            """CREATE TABLE IF NOT EXISTS proof_validation_steps (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), validation_id UUID NOT NULL REFERENCES proof_validations(id) ON DELETE CASCADE,
                position INTEGER NOT NULL DEFAULT 1, title VARCHAR(255) NOT NULL, instruction TEXT NOT NULL,
                expected_result TEXT, observed_result TEXT, result VARCHAR(16) NOT NULL DEFAULT 'pending',
                command_preview TEXT, created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS proof_artifacts (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(), validation_id UUID NOT NULL REFERENCES proof_validations(id) ON DELETE CASCADE,
                name VARCHAR(512) NOT NULL, artifact_type VARCHAR(32) NOT NULL DEFAULT 'text', description TEXT,
                content TEXT, mime_type VARCHAR(128), sha256 VARCHAR(64) NOT NULL, size_bytes INTEGER DEFAULT 0,
                is_sanitized BOOLEAN DEFAULT FALSE, metadata JSONB DEFAULT '{}',
                created_by UUID REFERENCES users(id) ON DELETE SET NULL, created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            """CREATE TABLE IF NOT EXISTS audit_trace_links (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
                scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
                validation_id UUID REFERENCES proof_validations(id) ON DELETE SET NULL,
                artifact_id UUID REFERENCES proof_artifacts(id) ON DELETE SET NULL,
                vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
                link_method VARCHAR(64) NOT NULL DEFAULT 'save_to_project',
                created_at TIMESTAMPTZ DEFAULT NOW()
            )""",
            "CREATE INDEX IF NOT EXISTS idx_proof_validations_project ON proof_validations(project_id)",
            "CREATE INDEX IF NOT EXISTS idx_proof_validations_vuln ON proof_validations(vulnerability_id)",
            "CREATE INDEX IF NOT EXISTS idx_proof_steps_validation ON proof_validation_steps(validation_id)",
            "CREATE INDEX IF NOT EXISTS idx_proof_artifacts_validation ON proof_artifacts(validation_id)",
            "CREATE INDEX IF NOT EXISTS idx_audit_trace_project ON audit_trace_links(project_id)",
            "CREATE INDEX IF NOT EXISTS idx_audit_trace_scan ON audit_trace_links(scan_id)",
            "CREATE INDEX IF NOT EXISTS idx_audit_trace_vulnerability ON audit_trace_links(vulnerability_id)",
            # AI conversations
            """CREATE TABLE IF NOT EXISTS ai_conversations (
                id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
                project_id UUID,
                user_id UUID,
                title VARCHAR(255),
                messages JSONB DEFAULT '[]',
                model VARCHAR(64),
                created_at TIMESTAMPTZ DEFAULT NOW(),
                updated_at TIMESTAMPTZ DEFAULT NOW()
            )""",
        ]
        for sql in migrations:
            try:
                await db.execute(text(sql))
                await db.commit()
            except Exception as e:
                await db.rollback()
                pass  # Ya existe o error menor — continuar

        # Settings defaults
        try:
            await db.execute(text("""
                INSERT INTO settings (key, value, description, category, is_secret) VALUES
                ('hibp_api_key','','HaveIBeenPwned API Key','apis',TRUE),
                ('abuseipdb_api_key','','AbuseIPDB API Key','apis',TRUE),
                ('hudsonrock_api_key','','Hudson Rock API Key','apis',TRUE),
                ('anthropic_api_key','','Anthropic Claude API Key','apis',TRUE),
                ('gemini_api_key','','Gemini API Key','apis',TRUE),
                ('shodan_api_key','','Shodan API Key','apis',TRUE),
                ('ai_provider','local_free','Proveedor IA: local_free|anthropic|gemini|openai_compatible|ollama','ai',FALSE),
                ('ai_api_key','','API key para proveedor OpenAI-compatible','ai',TRUE),
                ('ai_api_base','','Base URL para proveedor OpenAI-compatible u Ollama','ai',FALSE),
                ('ai_model','auditfabric-local-free','Modelo de IA','ai',FALSE),
                ('gemini_api_base','','Base URL para Gemini','ai',FALSE),
                ('gemini_model','gemini-2.5-flash-lite','Modelo Gemini','ai',FALSE),
                ('ai_temperature','0.7','Temperatura del modelo','ai',FALSE),
                ('ai_mode','pentest','Modo del asistente','ai',FALSE),
                ('ai_system_prompt','','System prompt personalizado','ai',FALSE),
                ('proxy_enabled','false','Activar proxy/Tor','privacy',FALSE),
                ('proxy_type','tor','Tipo de proxy','privacy',FALSE),
                ('proxy_host','127.0.0.1','Host del proxy','privacy',FALSE),
                ('proxy_port','9050','Puerto del proxy','privacy',FALSE),
                ('default_rate_limit','100','Requests por segundo','privacy',FALSE),
                ('report_company','AuditFabric','Empresa en informes','reports',FALSE),
                ('report_logo_url','','URL del logo','reports',FALSE),
                ('report_classification','CONFIDENCIAL','Clasificación de informes','reports',FALSE),
                ('automation_mail_enabled','false','Correo automatizado habilitado','automation',FALSE),
                ('automation_mail_host','','SMTP host','automation',FALSE),
                ('automation_mail_port','587','SMTP port','automation',FALSE),
                ('automation_mail_security','starttls','SMTP security','automation',FALSE),
                ('automation_mail_username','','SMTP username','automation',FALSE),
                ('automation_mail_password','','SMTP password','automation',TRUE),
                ('automation_mail_from_name','AuditFabric','Nombre remitente','automation',FALSE),
                ('automation_mail_from_email','','Email remitente','automation',FALSE),
                ('automation_mail_reply_to','','Reply-To','automation',FALSE),
                ('automation_mail_default_to','','Destinatarios por defecto','automation',FALSE),
                ('automation_mail_default_cc','','CC por defecto','automation',FALSE),
                ('automation_mail_default_bcc','','BCC por defecto','automation',FALSE)
                ON CONFLICT (key) DO NOTHING
            """))
        except Exception:
            pass
        await db.commit()


async def backfill_mvp_proof_validations():
    """Crea expedientes Proof iniciales para hallazgos MVP históricos sin duplicarlos."""
    async with AsyncSessionLocal() as db:
        try:
            await db.execute(text("""
                INSERT INTO proof_validations (
                    project_id, vulnerability_id, title, claim, target,
                    validation_level, confidence, status, source,
                    expected_result, observed_result, limitations, reproduction, metadata
                )
                SELECT
                    v.project_id,
                    v.id,
                    v.title,
                    CASE lower(s.type)
                        WHEN 'nmap' THEN
                            'La presencia del servicio o condición observada por Nmap debe quedar registrada sin inferir explotabilidad.'
                        WHEN 'nuclei' THEN
                            'El comportamiento reportado por Nuclei requiere confirmación reproducible antes de considerarse demostrado.'
                        ELSE
                            'El hallazgo reportado por OWASP ZAP requiere confirmación reproducible antes de considerarse demostrado.'
                    END,
                    COALESCE(NULLIF(s.target, ''), v.title),
                    CASE WHEN lower(s.type) = 'nmap' THEN 'v1' ELSE 'v0' END,
                    CASE WHEN lower(s.type) = 'nmap' THEN 'high' ELSE 'medium' END,
                    CASE WHEN lower(s.type) = 'nmap' THEN 'review' ELSE 'candidate' END,
                    lower(s.type),
                    CASE lower(s.type)
                        WHEN 'nmap' THEN 'Confirmar nuevamente la presencia del servicio durante una ventana autorizada.'
                        WHEN 'nuclei' THEN 'Reproducir de forma segura la detección de la template y conservar evidencia verificable.'
                        ELSE 'Confirmar el hallazgo DAST con una prueba dirigida y evidencia verificable.'
                    END,
                    COALESCE(v.proof, v.description, 'Hallazgo histórico importado desde el scan persistido.'),
                    CASE lower(s.type)
                        WHEN 'nmap' THEN 'V1 confirma presencia observada; no demuestra vulnerabilidad ni impacto.'
                        ELSE 'Resultado de scanner importado como candidato; requiere revisión humana.'
                    END,
                    CASE lower(s.type)
                        WHEN 'nmap' THEN 'Repetir un escaneo dirigido y autorizado sobre el servicio observado.'
                        WHEN 'nuclei' THEN 'Repetir la template específica dentro del RoE y revisar la evidencia.'
                        ELSE 'Repetir una prueba ZAP dirigida dentro del RoE y revisar request/response.'
                    END,
                    jsonb_build_object(
                        'automatic', true,
                        'origin', 'historical_backfill',
                        'source_tool', lower(s.type),
                        'source_scan_id', s.id::text
                    )
                FROM vulnerabilities v
                JOIN scans s ON s.id = v.source_scan_id
                WHERE lower(s.type) IN ('nmap', 'nuclei', 'zap')
                  AND NOT EXISTS (
                      SELECT 1
                      FROM proof_validations pv
                      WHERE pv.project_id = v.project_id
                        AND pv.vulnerability_id = v.id
                        AND pv.source = lower(s.type)
                  )
            """))

            await db.execute(text("""
                UPDATE audit_trace_links atl
                SET validation_id = pv.id
                FROM proof_validations pv, scans s
                WHERE atl.validation_id IS NULL
                  AND atl.vulnerability_id = pv.vulnerability_id
                  AND atl.scan_id = s.id
                  AND pv.project_id = atl.project_id
                  AND pv.source = lower(s.type)
            """))

            await db.execute(text("""
                INSERT INTO audit_trace_links (
                    project_id, scan_id, validation_id, vulnerability_id, link_method
                )
                SELECT
                    v.project_id, s.id, pv.id, v.id, 'historical_backfill'
                FROM vulnerabilities v
                JOIN scans s ON s.id = v.source_scan_id
                JOIN proof_validations pv
                  ON pv.project_id = v.project_id
                 AND pv.vulnerability_id = v.id
                 AND pv.source = lower(s.type)
                WHERE lower(s.type) IN ('nmap', 'nuclei', 'zap')
                  AND NOT EXISTS (
                      SELECT 1
                      FROM audit_trace_links atl
                      WHERE atl.project_id = v.project_id
                        AND atl.scan_id = s.id
                        AND atl.vulnerability_id = v.id
                  )
            """))

            await db.commit()
        except Exception as exc:
            await db.rollback()
            print(f"⚠ Backfill Proof Engine omitido: {type(exc).__name__}: {exc}")


async def migrate_brand_defaults():
    """Actualiza solo defaults de marca cuando la instalación opta por migrarlos."""
    previous = os.getenv("AUDITFABRIC_PREVIOUS_BRAND", "").strip()
    if not previous or previous == "AuditFabric":
        return
    async with AsyncSessionLocal() as db:
        for key, old, new in (
            ("report_company", previous, "AuditFabric"),
            ("automation_mail_from_name", previous, "AuditFabric"),
            ("ai_model", previous.lower() + "-local-free", "auditfabric-local-free"),
        ):
            await db.execute(text(
                "UPDATE settings SET value=:new WHERE key=:key AND value=:old"
            ), {"key": key, "old": old, "new": new})
        await db.commit()


@asynccontextmanager
async def lifespan(app: FastAPI):
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    await run_migrations()
    await backfill_mvp_proof_validations()
    await migrate_brand_defaults()
    await create_default_admin()
    automation_router.ensure_scheduler_started()
    backup_recovery_router.ensure_scheduler_started()
    yield
    await backup_recovery_router.stop_scheduler()
    await automation_router.stop_scheduler()


app = FastAPI(
    title="AuditFabric API",
    version="2.1.0",
    lifespan=lifespan,
    docs_url="/api/docs",
    redoc_url="/api/redoc",
)

allowed_origins = [
    origin.strip()
    for origin in os.getenv("ALLOWED_ORIGINS", "http://localhost:8080,http://127.0.0.1:8080").split(",")
    if origin.strip()
]
app.add_middleware(
    CORSMiddleware, allow_origins=allowed_origins, allow_credentials=True,
    allow_methods=["*"], allow_headers=["*"],
)

# Routers
app.include_router(auth.router,             prefix="/api/auth",            tags=["Auth"])
app.include_router(users_router.router,     prefix="/api/users",           tags=["Usuarios"])
app.include_router(projects.router,         prefix="/api/projects",        tags=["Proyectos"])
app.include_router(assets.router,           prefix="/api/assets",          tags=["Activos"])
app.include_router(vulnerabilities.router,  prefix="/api/vulnerabilities", tags=["Vulnerabilidades"])
app.include_router(scans.router,            prefix="/api/scans",           tags=["Scans"])
app.include_router(breach.router,           prefix="/api/breach",          tags=["Brechas"])
app.include_router(alerts.router,           prefix="/api/alerts",          tags=["Alertas"])
app.include_router(notes.router,            prefix="/api/notes",           tags=["Notas"])
app.include_router(ai_router.router,        prefix="/api/ai",              tags=["IA"])
app.include_router(tools.router,            prefix="/api/tools",           tags=["Herramientas"])
app.include_router(frameworks.router,       prefix="/api/frameworks",      tags=["Frameworks"])
app.include_router(results.router,          prefix="/api/results",         tags=["Resultados"])
app.include_router(settings_router.router,  prefix="/api/settings",        tags=["Configuración"])
app.include_router(reports_router.router,   prefix="/api/reports",         tags=["Informes"])
app.include_router(automation_router.router, prefix="/api/automation",     tags=["Automatización"])
app.include_router(ioc_router.router,       prefix="/api/ioc",             tags=["IOC"])
app.include_router(cve_router.router,       prefix="/api/cve",             tags=["CVE"])
app.include_router(roe_router.router,       prefix="/api/roe",             tags=["RoE"])
app.include_router(audit.router,            prefix="/api/audit",           tags=["Auditoría"])
app.include_router(proof_router.router,     prefix="/api/proof",           tags=["Proof Engine"])
app.include_router(action_plans_router.router, prefix="/api/action-plans", tags=["Planes de acción"])
app.include_router(governance_router.router, prefix="/api/governance", tags=["Gobierno y expediente"])
app.include_router(security_program_router.router, prefix="/api/security-program", tags=["Programa Integral de Seguridad"])
app.include_router(enterprise_router.router, prefix="/api/enterprise", tags=["Operación del Programa"])
app.include_router(backup_recovery_router.router, prefix="/api/backup", tags=["Respaldo y recuperación"])


@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "AuditFabric API", "version": "2.1.0"}


static_dir = "/app/static"
if os.path.isdir(f"{static_dir}/assets"):
    app.mount("/assets", StaticFiles(directory=f"{static_dir}/assets"), name="assets")

uploads_dir = "/app/uploads"
os.makedirs(uploads_dir, exist_ok=True)
branding_dir = f"{uploads_dir}/branding"
os.makedirs(branding_dir, exist_ok=True)
# Sólo el branding es público para que los documentos y la SPA puedan mostrarlo.
# Evidencias e informes de automatización se descargan por endpoints autenticados.
app.mount("/uploads/branding", StaticFiles(directory=branding_dir), name="branding")


@app.get("/{full_path:path}", include_in_schema=False)
async def serve_frontend(full_path: str, request: Request):
    if full_path.startswith("api/"):
        return JSONResponse({"detail": "Not found"}, status_code=404)
    index = f"{static_dir}/index.html"
    if os.path.isfile(index):
        return FileResponse(index)
    return JSONResponse({"message": "AuditFabric API v2.1 corriendo."})
