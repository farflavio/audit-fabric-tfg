-- AuditFabric — Schema inicial
-- Ejecutado automáticamente al crear el contenedor

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
CREATE EXTENSION IF NOT EXISTS "pg_trgm";

-- ─── USUARIOS ─────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    username VARCHAR(64) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    hashed_password TEXT NOT NULL,
    role VARCHAR(32) DEFAULT 'analyst',  -- admin | analyst | viewer
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── PROYECTOS ────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS projects (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(255) NOT NULL,
    description TEXT,
    client VARCHAR(255),
    scope TEXT,                          -- IPs, dominios, URLs
    status VARCHAR(32) DEFAULT 'active', -- active | completed | archived
    risk_level VARCHAR(16) DEFAULT 'medium', -- critical | high | medium | low
    owner_id UUID REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── ACTIVOS (assets) ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS assets (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    type VARCHAR(32) NOT NULL,           -- ip | domain | url | email | host
    value VARCHAR(512) NOT NULL,
    tags TEXT[],
    notes TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── VULNERABILIDADES ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS vulnerabilities (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    asset_id UUID REFERENCES assets(id) ON DELETE SET NULL,
    source_scan_id UUID,
    title VARCHAR(512) NOT NULL,
    description TEXT,
    severity VARCHAR(16) NOT NULL,       -- critical | high | medium | low | info
    cvss_score NUMERIC(4,1),
    cve_id VARCHAR(32),
    status VARCHAR(32) DEFAULT 'open',  -- open | in_progress | resolved | accepted
    proof TEXT,                          -- evidencia / PoC
    remediation TEXT,
    discovered_at TIMESTAMPTZ DEFAULT NOW(),
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── SCANS / PENTESTS ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS scans (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    name VARCHAR(255) NOT NULL,
    type VARCHAR(64) NOT NULL,           -- recon | port_scan | web | password | breach | osint
    target TEXT NOT NULL,
    config JSONB DEFAULT '{}',           -- parámetros del scan
    status VARCHAR(32) DEFAULT 'pending', -- pending | running | completed | failed
    results JSONB DEFAULT '[]',
    summary TEXT,
    started_at TIMESTAMPTZ,
    completed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── CONSULTAS DE BRECHAS ─────────────────────────────────────
ALTER TABLE vulnerabilities
    DROP CONSTRAINT IF EXISTS vulnerabilities_source_scan_id_fkey;
ALTER TABLE vulnerabilities
    ADD CONSTRAINT vulnerabilities_source_scan_id_fkey
    FOREIGN KEY (source_scan_id) REFERENCES scans(id) ON DELETE SET NULL;
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_source_scan ON vulnerabilities(source_scan_id);

CREATE TABLE IF NOT EXISTS breach_queries (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    query_type VARCHAR(32) NOT NULL,     -- email | domain | password_hash | ip
    query_value VARCHAR(512) NOT NULL,
    source VARCHAR(64) NOT NULL,         -- hibp | leakix | abuseipdb | pwned_passwords
    results JSONB DEFAULT '[]',
    breach_count INTEGER DEFAULT 0,
    is_pwned BOOLEAN DEFAULT FALSE,
    queried_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── ALERTAS ──────────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    title VARCHAR(512) NOT NULL,
    message TEXT,
    severity VARCHAR(16) DEFAULT 'medium',
    status VARCHAR(32) DEFAULT 'open',   -- open | acknowledged | resolved
    source VARCHAR(64),                  -- manual | scan | breach | ai
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── NOTAS / REPORTES ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS notes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    author_id UUID REFERENCES users(id) ON DELETE SET NULL,
    title VARCHAR(512),
    content TEXT NOT NULL,
    note_type VARCHAR(32) DEFAULT 'general', -- general | finding | remediation | executive
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── ÍNDICES ──────────────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_project ON vulnerabilities(project_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity ON vulnerabilities(severity);
CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id);
CREATE INDEX IF NOT EXISTS idx_assets_project ON assets(project_id);
CREATE INDEX IF NOT EXISTS idx_breach_queries_project ON breach_queries(project_id);
CREATE INDEX IF NOT EXISTS idx_alerts_project ON alerts(project_id);

-- ─── USUARIO ADMIN POR DEFECTO ────────────────────────────────
-- Contraseña inicial: ADMIN_INITIAL_PASSWORD del entorno (sin valor predeterminado).

-- El usuario admin se crea automáticamente al iniciar la aplicación (ver main.py)

-- ─── CONFIGURACIÓN / SETTINGS ────────────────────────────────
CREATE TABLE IF NOT EXISTS settings (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    key VARCHAR(128) UNIQUE NOT NULL,
    value TEXT,
    description TEXT,
    category VARCHAR(64) DEFAULT 'general',
    is_secret BOOLEAN DEFAULT FALSE,
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Valores por defecto
INSERT INTO settings (key, value, description, category, is_secret) VALUES
('hibp_api_key',        '',     'HaveIBeenPwned API Key (gratis en haveibeenpwned.com/API/Key)', 'apis', TRUE),
('abuseipdb_api_key',   '',     'AbuseIPDB API Key (gratis en abuseipdb.com)', 'apis', TRUE),
('hudsonrock_api_key',  '',     'Hudson Rock API Key (api.hudsonrock.com)', 'apis', TRUE),
('anthropic_api_key',   '',     'Anthropic Claude API Key (console.anthropic.com)', 'apis', TRUE),
('shodan_api_key',      '',     'Shodan API Key (account.shodan.io)', 'apis', TRUE),
('ai_provider',         'local_free', 'Proveedor IA: local_free|anthropic|openai_compatible|ollama', 'ai', FALSE),
('ai_api_key',          '',     'API key para proveedor OpenAI-compatible', 'ai', TRUE),
('ai_api_base',         '',     'Base URL para proveedor OpenAI-compatible u Ollama', 'ai', FALSE),
('ai_model',            'auditfabric-local-free', 'Modelo de IA a usar', 'ai', FALSE),
('ai_temperature',      '0.7',  'Temperatura del modelo (0.1-1.0)', 'ai', FALSE),
('ai_mode',             'pentest', 'Modo del asistente: pentest|defensive|executive|general', 'ai', FALSE),
('ai_system_prompt',    '',     'System prompt personalizado (vacío = usar default)', 'ai', FALSE),
('proxy_enabled',       'false','Activar proxy/Tor para herramientas', 'privacy', FALSE),
('proxy_type',          'tor',  'Tipo de proxy: tor|socks5|http', 'privacy', FALSE),
('proxy_host',          '127.0.0.1', 'Host del proxy', 'privacy', FALSE),
('proxy_port',          '9050', 'Puerto del proxy', 'privacy', FALSE),
('default_rate_limit',  '100',  'Requests por segundo (0 = sin límite)', 'privacy', FALSE),
('report_company',      'AuditFabric', 'Nombre de la empresa en informes', 'reports', FALSE),
('report_logo_url',     '',     'URL del logo para informes', 'reports', FALSE),
('report_classification','CONFIDENCIAL', 'Clasificación por defecto de informes', 'reports', FALSE)
ON CONFLICT (key) DO NOTHING;

-- ─── HISTORIAL DE CONVERSACIONES IA ──────────────────────────
CREATE TABLE IF NOT EXISTS ai_conversations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    user_id UUID REFERENCES users(id) ON DELETE SET NULL,
    title VARCHAR(255),
    messages JSONB DEFAULT '[]',
    model VARCHAR(64),
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── GESTIÓN DE USUARIOS (ya existe tabla users) ─────────────
-- Agregar columna last_login si no existe
ALTER TABLE users ADD COLUMN IF NOT EXISTS last_login TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS full_name VARCHAR(255);
ALTER TABLE users ADD COLUMN IF NOT EXISTS avatar_color VARCHAR(16) DEFAULT '#00d4ff';

-- ─── IOC MANAGER ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS iocs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    type VARCHAR(32) NOT NULL,        -- ip | domain | hash_md5 | hash_sha1 | hash_sha256 | url | email | cve | yara_rule | sigma_rule
    value TEXT NOT NULL,
    description TEXT,
    severity VARCHAR(16) DEFAULT 'medium',
    confidence INTEGER DEFAULT 50,    -- 0-100
    tags TEXT[],
    source VARCHAR(128),              -- manual | threatfox | malwarebazaar | otx | abuseipdb | auto
    tlp VARCHAR(16) DEFAULT 'amber',  -- white | green | amber | red
    is_active BOOLEAN DEFAULT TRUE,
    first_seen TIMESTAMPTZ DEFAULT NOW(),
    last_seen TIMESTAMPTZ DEFAULT NOW(),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── THREAT INTEL FEEDS ──────────────────────────────────────
CREATE TABLE IF NOT EXISTS threat_feeds (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name VARCHAR(128) NOT NULL,
    url TEXT NOT NULL,
    feed_type VARCHAR(32),             -- ip | domain | hash | mixed
    last_fetched TIMESTAMPTZ,
    ioc_count INTEGER DEFAULT 0,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

INSERT INTO threat_feeds (name, url, feed_type) VALUES
('ThreatFox IOCs',      'https://threatfox-api.abuse.ch/api/v1/', 'mixed'),
('MalwareBazaar',       'https://mb-api.abuse.ch/api/v1/',        'hash'),
('URLhaus',             'https://urlhaus-api.abuse.ch/v1/',        'url'),
('Feodo Tracker',       'https://feodotracker.abuse.ch/downloads/ipblocklist.csv', 'ip'),
('SSLBL Botnet C2',     'https://sslbl.abuse.ch/blacklist/sslblacklist.csv',       'domain')
ON CONFLICT DO NOTHING;

-- ─── CVE LOOKUPS ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS cve_lookups (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    cve_id VARCHAR(32) UNIQUE NOT NULL,
    description TEXT,
    cvss_v3 NUMERIC(4,1),
    cvss_v2 NUMERIC(4,1),
    severity VARCHAR(16),
    published_date DATE,
    modified_date DATE,
    references TEXT[],
    cpe TEXT[],
    data JSONB DEFAULT '{}',
    cached_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── EVIDENCIAS ──────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS evidences (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    vuln_id UUID REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    filename VARCHAR(512) NOT NULL,
    original_name VARCHAR(512),
    mime_type VARCHAR(128),
    size_bytes INTEGER,
    description TEXT,
    evidence_type VARCHAR(32) DEFAULT 'screenshot',  -- screenshot | log | pcap | script | other
    data TEXT,                                        -- base64 para imágenes pequeñas
    uploaded_by UUID REFERENCES users(id),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── RULES OF ENGAGEMENT ─────────────────────────────────────
CREATE TABLE IF NOT EXISTS rules_of_engagement (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE UNIQUE,
    start_date DATE,
    end_date DATE,
    testing_hours VARCHAR(128),       -- "L-V 08:00-18:00 GMT-3"
    excluded_ips TEXT,
    excluded_paths TEXT,
    max_request_rate INTEGER DEFAULT 100,
    emergency_contact VARCHAR(255),
    authorization_letter TEXT,
    methodology VARCHAR(64) DEFAULT 'PTES',  -- PTES | OWASP | OSSTMM | NIST
    pentest_type VARCHAR(32) DEFAULT 'blackbox',  -- blackbox | greybox | whitebox
    notes TEXT,
    signed_by VARCHAR(255),
    signed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── VULN TEMPLATES ──────────────────────────────────────────
CREATE TABLE IF NOT EXISTS vuln_templates (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    title VARCHAR(512) NOT NULL,
    description TEXT,
    severity VARCHAR(16) NOT NULL,
    cvss_score NUMERIC(4,1),
    cve_id VARCHAR(32),
    category VARCHAR(64),             -- injection | auth | crypto | config | disclosure | etc
    remediation TEXT,
    references TEXT[],
    owasp_category VARCHAR(8),
    cwe_id VARCHAR(16),
    tags TEXT[],
    is_builtin BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── RETESTING ───────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS retests (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    vuln_id UUID REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    requested_by UUID REFERENCES users(id),
    tested_by UUID REFERENCES users(id),
    status VARCHAR(32) DEFAULT 'pending',  -- pending | in_progress | fixed | not_fixed | partial
    scheduled_date DATE,
    completed_date DATE,
    notes TEXT,
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── DETECTION RULES ─────────────────────────────────────────
CREATE TABLE IF NOT EXISTS detection_rules (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID REFERENCES projects(id) ON DELETE CASCADE,
    vuln_id UUID REFERENCES vulnerabilities(id) ON DELETE SET NULL,
    rule_type VARCHAR(32) NOT NULL,   -- sigma | yara | suricata | snort
    title VARCHAR(512) NOT NULL,
    content TEXT NOT NULL,
    description TEXT,
    mitre_technique VARCHAR(32),
    severity VARCHAR(16) DEFAULT 'medium',
    generated_by VARCHAR(32) DEFAULT 'ai',  -- ai | manual
    created_at TIMESTAMPTZ DEFAULT NOW()
);

-- ─── ÍNDICES NUEVOS ──────────────────────────────────────────
CREATE INDEX IF NOT EXISTS idx_iocs_project ON iocs(project_id);
CREATE INDEX IF NOT EXISTS idx_iocs_type ON iocs(type);
CREATE INDEX IF NOT EXISTS idx_iocs_value ON iocs USING gin(to_tsvector('english', value));
CREATE INDEX IF NOT EXISTS idx_evidences_vuln ON evidences(vuln_id);
CREATE INDEX IF NOT EXISTS idx_retests_vuln ON retests(vuln_id);
CREATE INDEX IF NOT EXISTS idx_detection_rules_project ON detection_rules(project_id);

-- ─── PROOF ENGINE / VALIDACIÓN CONTROLADA ───────────────────
CREATE TABLE IF NOT EXISTS proof_validations (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    vulnerability_id UUID REFERENCES vulnerabilities(id) ON DELETE SET NULL,
    title VARCHAR(512) NOT NULL,
    claim TEXT NOT NULL,
    target VARCHAR(1024) NOT NULL,
    validation_level VARCHAR(8) NOT NULL DEFAULT 'v0' CHECK (validation_level IN ('v0','v1','v2','v3','v4')),
    confidence VARCHAR(16) NOT NULL DEFAULT 'low',
    status VARCHAR(32) NOT NULL DEFAULT 'candidate' CHECK (status IN ('candidate','in_progress','review','validated','rejected')),
    source VARCHAR(128), recipe_id VARCHAR(128), expected_result TEXT, observed_result TEXT,
    limitations TEXT, reproduction TEXT, safe_stop_reason TEXT, metadata JSONB DEFAULT '{}',
    created_by UUID REFERENCES users(id) ON DELETE SET NULL,
    reviewed_by UUID REFERENCES users(id) ON DELETE SET NULL,
    reviewed_at TIMESTAMPTZ, created_at TIMESTAMPTZ DEFAULT NOW(), updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS proof_validation_steps (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    validation_id UUID NOT NULL REFERENCES proof_validations(id) ON DELETE CASCADE,
    position INTEGER NOT NULL DEFAULT 1, title VARCHAR(255) NOT NULL, instruction TEXT NOT NULL,
    expected_result TEXT, observed_result TEXT, result VARCHAR(16) NOT NULL DEFAULT 'pending',
    command_preview TEXT, created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS proof_artifacts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    validation_id UUID NOT NULL REFERENCES proof_validations(id) ON DELETE CASCADE,
    name VARCHAR(512) NOT NULL, artifact_type VARCHAR(32) NOT NULL DEFAULT 'text',
    description TEXT, content TEXT, mime_type VARCHAR(128), sha256 VARCHAR(64) NOT NULL,
    size_bytes INTEGER DEFAULT 0, is_sanitized BOOLEAN DEFAULT FALSE, metadata JSONB DEFAULT '{}',
    created_by UUID REFERENCES users(id) ON DELETE SET NULL, created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_proof_validations_project ON proof_validations(project_id);
CREATE INDEX IF NOT EXISTS idx_proof_validations_vuln ON proof_validations(vulnerability_id);
CREATE INDEX IF NOT EXISTS idx_proof_steps_validation ON proof_validation_steps(validation_id);
CREATE INDEX IF NOT EXISTS idx_proof_artifacts_validation ON proof_artifacts(validation_id);

CREATE TABLE IF NOT EXISTS audit_trace_links (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    project_id UUID NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    scan_id UUID NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    validation_id UUID REFERENCES proof_validations(id) ON DELETE SET NULL,
    artifact_id UUID REFERENCES proof_artifacts(id) ON DELETE SET NULL,
    vulnerability_id UUID NOT NULL REFERENCES vulnerabilities(id) ON DELETE CASCADE,
    link_method VARCHAR(64) NOT NULL DEFAULT 'save_to_project',
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_audit_trace_project ON audit_trace_links(project_id);
CREATE INDEX IF NOT EXISTS idx_audit_trace_scan ON audit_trace_links(scan_id);
CREATE INDEX IF NOT EXISTS idx_audit_trace_vulnerability ON audit_trace_links(vulnerability_id);

-- Las ampliaciones de Planes de acción se aplican también desde las migraciones
-- aditivas de backend/main.py para instalaciones existentes.
