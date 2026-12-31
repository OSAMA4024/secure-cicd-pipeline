-- Week 4 Days 27-30: account authentication and per-application ownership.
-- Run against PostgreSQL after migrations 001-003. Existing rows are preserved
-- with a NULL application_id and are intentionally not exposed to new accounts.

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    password_hash VARCHAR(255) NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE TABLE IF NOT EXISTS applications (
    id UUID PRIMARY KEY,
    owner_user_id UUID NOT NULL REFERENCES users(id) ON DELETE RESTRICT,
    name VARCHAR(120) NOT NULL,
    repository_url VARCHAR(500),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_applications_owner_name UNIQUE (owner_user_id, name)
);
CREATE INDEX IF NOT EXISTS ix_applications_owner_user_id ON applications (owner_user_id);

ALTER TABLE builds
    ADD COLUMN IF NOT EXISTS application_id UUID REFERENCES applications(id) ON DELETE RESTRICT;
ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS application_id UUID REFERENCES applications(id) ON DELETE RESTRICT;
ALTER TABLE scan_reports
    ADD COLUMN IF NOT EXISTS application_id UUID REFERENCES applications(id) ON DELETE RESTRICT;
ALTER TABLE policy_evaluations
    ADD COLUMN IF NOT EXISTS application_id UUID REFERENCES applications(id) ON DELETE RESTRICT;

CREATE INDEX IF NOT EXISTS ix_builds_application_id ON builds (application_id);
CREATE INDEX IF NOT EXISTS ix_findings_application_id ON findings (application_id);
CREATE INDEX IF NOT EXISTS ix_scan_reports_application_id ON scan_reports (application_id);
CREATE INDEX IF NOT EXISTS ix_policy_evaluations_application_id ON policy_evaluations (application_id);

-- Build numbers are scoped to an application; NULL legacy application IDs remain
-- untouched and available only for explicit offline/data-migration handling.
ALTER TABLE builds DROP CONSTRAINT IF EXISTS builds_build_number_key;
ALTER TABLE builds
    ADD CONSTRAINT uq_builds_application_build_number
    UNIQUE (application_id, build_number);
