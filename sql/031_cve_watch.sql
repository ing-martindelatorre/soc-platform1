-- =============================================================================
-- 031_cve_watch.sql
-- Vigilancia proactiva de CVEs (módulo app/modules/cve_watch).
--
-- Busca en NVD los CVEs nuevos/modificados, los cruza con el inventario de
-- tecnología propio (SentinelOne, Nmap, FortiGate, cPanel + lista manual) y
-- abre un ticket por cada CVE que nos afecta. Los tickets se recuerdan por
-- correo hasta que alguien los cierra documentando la mitigación.
--
-- Idempotente: se puede aplicar varias veces.
-- =============================================================================

-- Configuración global (una sola fila, id = 1)
CREATE TABLE IF NOT EXISTS cve_watch_config (
    id                     INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    min_cvss               NUMERIC(3,1) NOT NULL DEFAULT 7.0,
    max_cve_age_days       INT          NOT NULL DEFAULT 60,
    initial_lookback_days  INT          NOT NULL DEFAULT 7,
    -- Horas entre recordatorios según prioridad del ticket
    reminder_hours         JSONB        NOT NULL DEFAULT '{"kev": 24, "critical": 24, "high": 72, "other": 168}',
    recipients_default     TEXT[]       NOT NULL DEFAULT '{}',
    -- {"red": ["a@x.com"], "servidores": [...], ...}
    recipients_by_category JSONB        NOT NULL DEFAULT '{}',
    -- Proveedores que no usamos: se ignoran en coincidencias por palabra clave
    -- y se ocultan de las sugerencias del inventario
    excluded_vendors       TEXT[]       NOT NULL DEFAULT '{oracle}',
    notifications_enabled  BOOLEAN      NOT NULL DEFAULT TRUE,
    last_poll_end          TIMESTAMPTZ,
    updated_at             TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

INSERT INTO cve_watch_config (id) VALUES (1) ON CONFLICT (id) DO NOTHING;

-- Productos vigilados: qué tecnología nos interesa y cómo reconocerla
CREATE TABLE IF NOT EXISTS cve_watch_products (
    id                 BIGSERIAL PRIMARY KEY,
    name               TEXT        NOT NULL UNIQUE,
    category           TEXT        NOT NULL DEFAULT 'aplicaciones',
    -- "vendor:product" de CPE 2.3; admite comodín final: "microsoft:windows_11*"
    cpes               TEXT[]      NOT NULL DEFAULT '{}',
    -- Frases buscadas en la descripción cuando NVD aún no asigna CPEs
    keywords           TEXT[]      NOT NULL DEFAULT '{}',
    exclude_keywords   TEXT[]      NOT NULL DEFAULT '{}',
    -- Patrones ILIKE contra tech_inventory.product (activos y versiones);
    -- con prefijo "!" excluyen (p. ej. "!%Native Client%")
    inventory_patterns TEXT[]      NOT NULL DEFAULT '{}',
    -- Versiones declaradas a mano (para lo que no se detecta solo)
    manual_versions    TEXT[]      NOT NULL DEFAULT '{}',
    -- NULL = usa cve_watch_config.min_cvss
    min_cvss           NUMERIC(3,1),
    -- TRUE = solo abre ticket si el CVE está en CISA KEV (p. ej. navegadores
    -- que se actualizan solos)
    only_kev           BOOLEAN     NOT NULL DEFAULT FALSE,
    enabled            BOOLEAN     NOT NULL DEFAULT TRUE,
    notes              TEXT,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at         TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Inventario de tecnología detectada (se reconstruye en cada corrida de inventario)
CREATE TABLE IF NOT EXISTS tech_inventory (
    id         BIGSERIAL PRIMARY KEY,
    source     TEXT        NOT NULL,  -- s1_app | s1_os | nmap | fortinet | cpanel
    asset      TEXT        NOT NULL,
    product    TEXT        NOT NULL,
    vendor     TEXT,
    version    TEXT        NOT NULL DEFAULT '',
    detail     TEXT,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (source, asset, product, version)
);

-- Por si la tabla se creó con una versión previa de esta migración
ALTER TABLE cve_watch_products ADD COLUMN IF NOT EXISTS only_kev BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_tech_inventory_product ON tech_inventory (lower(product));

-- Un ticket por CVE que nos afecta
CREATE TABLE IF NOT EXISTS cve_tickets (
    id                  BIGSERIAL PRIMARY KEY,
    cve_id              TEXT         NOT NULL UNIQUE,
    title               TEXT,
    description         TEXT,
    cvss_score          NUMERIC(3,1),
    cvss_version        TEXT,
    cvss_vector         TEXT,
    severity            TEXT,         -- critical | high | medium | low | none
    priority            TEXT NOT NULL, -- kev | critical | high | other
    in_kev              BOOLEAN      NOT NULL DEFAULT FALSE,
    kev_ransomware      BOOLEAN      NOT NULL DEFAULT FALSE,
    kev_date_added      DATE,
    kev_due_date        DATE,
    kev_required_action TEXT,
    epss                NUMERIC(6,5),
    epss_percentile     NUMERIC(6,5),
    published_at        TIMESTAMPTZ,
    nvd_last_modified   TIMESTAMPTZ,
    nvd_status          TEXT,
    category            TEXT,
    categories          TEXT[]       NOT NULL DEFAULT '{}',
    matched_products    JSONB        NOT NULL DEFAULT '[]',
    affected_assets     JSONB        NOT NULL DEFAULT '[]',
    match_method        TEXT,         -- cpe | keyword
    refs                JSONB        NOT NULL DEFAULT '[]',
    status              TEXT         NOT NULL DEFAULT 'abierto'
                        CHECK (status IN ('abierto', 'en_proceso', 'mitigado', 'no_aplica', 'riesgo_aceptado')),
    assigned_to         TEXT,
    resolution_note     TEXT,
    resolved_by         TEXT,
    resolved_at         TIMESTAMPTZ,
    last_notified_at    TIMESTAMPTZ,
    notify_count        INT          NOT NULL DEFAULT 0,
    created_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ  NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cve_tickets_status ON cve_tickets (status);
CREATE INDEX IF NOT EXISTS idx_cve_tickets_created_at ON cve_tickets (created_at DESC);

-- Historial de cada ticket (creación, cambios de estado, comentarios, avisos)
CREATE TABLE IF NOT EXISTS cve_ticket_events (
    id          BIGSERIAL PRIMARY KEY,
    ticket_id   BIGINT      NOT NULL REFERENCES cve_tickets (id) ON DELETE CASCADE,
    event_type  TEXT        NOT NULL,  -- creado | estado | comentario | notificado | recordatorio | escalado | actualizado
    actor       TEXT,
    from_status TEXT,
    to_status   TEXT,
    note        TEXT,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_cve_ticket_events_ticket ON cve_ticket_events (ticket_id, created_at);
