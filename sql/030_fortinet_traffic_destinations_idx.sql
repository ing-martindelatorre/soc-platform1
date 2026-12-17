-- =============================================================================
-- 030_fortinet_traffic_destinations_idx.sql
-- Índices parciales para la vista "Destinos de tráfico" del dashboard Fortinet
-- (/api/fortinet/traffic). Agrega tráfico forward (app/IP/bytes) y webfilter
-- (dominios) por ventana de tiempo; sin estos índices el planner combina
-- idx_forti_threats_source + idx_forti_threats_device_time con un BitmapAnd
-- costoso. Idempotente. En una BD existente conviene crearlos con
-- CREATE INDEX CONCURRENTLY para no bloquear las inserciones del scheduler.
-- =============================================================================

CREATE INDEX IF NOT EXISTS idx_forti_threats_traffic_time
    ON fortinet_threats (collected_at DESC, device_name)
    WHERE source = 'traffic';

CREATE INDEX IF NOT EXISTS idx_forti_threats_webfilter_time
    ON fortinet_threats (collected_at DESC, device_name)
    WHERE source = 'webfilter';
