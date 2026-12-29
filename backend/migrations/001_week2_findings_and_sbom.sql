-- Week 2 schema additions for finding deduplication and SBOM inventory.
-- Run against PostgreSQL once. Existing records are preserved.

ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS package_name VARCHAR(255),
    ADD COLUMN IF NOT EXISTS location TEXT,
    ADD COLUMN IF NOT EXISTS correlation_key VARCHAR(255);

CREATE INDEX IF NOT EXISTS ix_findings_correlation_key
    ON findings (correlation_key);

CREATE TABLE IF NOT EXISTS sbom_components (
    id UUID PRIMARY KEY,
    report_id UUID NOT NULL,
    component_id VARCHAR(255),
    name VARCHAR(255) NOT NULL,
    version VARCHAR(255),
    component_type VARCHAR(100),
    purl TEXT,
    location TEXT
);

CREATE INDEX IF NOT EXISTS ix_sbom_components_report_id
    ON sbom_components (report_id);
