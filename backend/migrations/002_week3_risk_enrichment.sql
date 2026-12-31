-- Week 3 schema additions for CVSS, EPSS, and combined risk scoring.
-- Run against PostgreSQL once. Existing findings and reports are preserved.

ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS cvss_score DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS cvss_vector TEXT,
    ADD COLUMN IF NOT EXISTS cvss_version VARCHAR(20),
    ADD COLUMN IF NOT EXISTS cvss_source VARCHAR(100),
    ADD COLUMN IF NOT EXISTS cvss_updated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS epss_probability DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS epss_percentile DOUBLE PRECISION,
    ADD COLUMN IF NOT EXISTS epss_score_date TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS epss_updated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS risk_formula_version VARCHAR(50),
    ADD COLUMN IF NOT EXISTS risk_calculated_at TIMESTAMPTZ;

ALTER TABLE findings
    DROP CONSTRAINT IF EXISTS ck_findings_cvss_score,
    DROP CONSTRAINT IF EXISTS ck_findings_epss_probability,
    DROP CONSTRAINT IF EXISTS ck_findings_epss_percentile,
    DROP CONSTRAINT IF EXISTS ck_findings_risk_score;

ALTER TABLE findings
    ADD CONSTRAINT ck_findings_cvss_score
        CHECK (cvss_score IS NULL OR (cvss_score >= 0 AND cvss_score <= 10)),
    ADD CONSTRAINT ck_findings_epss_probability
        CHECK (epss_probability IS NULL OR (epss_probability >= 0 AND epss_probability <= 1)),
    ADD CONSTRAINT ck_findings_epss_percentile
        CHECK (epss_percentile IS NULL OR (epss_percentile >= 0 AND epss_percentile <= 1)),
    ADD CONSTRAINT ck_findings_risk_score
        CHECK (risk_score IS NULL OR (risk_score >= 0 AND risk_score <= 100));

CREATE INDEX IF NOT EXISTS ix_findings_cvss_score ON findings (cvss_score);
CREATE INDEX IF NOT EXISTS ix_findings_epss_probability ON findings (epss_probability);
CREATE INDEX IF NOT EXISTS ix_findings_risk_score ON findings (risk_score);
