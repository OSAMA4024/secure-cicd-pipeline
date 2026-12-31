-- Week 3 Days 18-21: risk classification, build comparisons, policy evaluation,
-- release decisions, and approval history.
-- Run once against PostgreSQL. Existing records are preserved.

ALTER TABLE findings
    ADD COLUMN IF NOT EXISTS risk_category VARCHAR(20),
    ADD COLUMN IF NOT EXISTS risk_status VARCHAR(20),
    ADD COLUMN IF NOT EXISTS risk_classified_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS build_id UUID;

ALTER TABLE scan_reports
    ADD COLUMN IF NOT EXISTS build_id UUID;

CREATE INDEX IF NOT EXISTS ix_findings_risk_category ON findings (risk_category);
CREATE INDEX IF NOT EXISTS ix_findings_risk_status ON findings (risk_status);
CREATE INDEX IF NOT EXISTS ix_findings_build_id ON findings (build_id);
CREATE INDEX IF NOT EXISTS ix_scan_reports_build_id ON scan_reports (build_id);

CREATE TABLE IF NOT EXISTS builds (
    id UUID PRIMARY KEY,
    build_number VARCHAR(100) NOT NULL UNIQUE,
    commit_sha VARCHAR(255),
    branch VARCHAR(255),
    repository VARCHAR(255),
    status VARCHAR(30) NOT NULL DEFAULT 'Created',
    metadata JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_builds_build_number ON builds (build_number);

CREATE TABLE IF NOT EXISTS build_findings (
    build_id UUID NOT NULL REFERENCES builds(id) ON DELETE CASCADE,
    finding_id UUID NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    PRIMARY KEY (build_id, finding_id)
);
CREATE INDEX IF NOT EXISTS ix_build_findings_build_id ON build_findings (build_id);
CREATE INDEX IF NOT EXISTS ix_build_findings_finding_id ON build_findings (finding_id);

CREATE TABLE IF NOT EXISTS regression_comparisons (
    id UUID PRIMARY KEY,
    current_build_id UUID NOT NULL REFERENCES builds(id),
    baseline_build_id UUID NOT NULL REFERENCES builds(id),
    new_count INTEGER NOT NULL DEFAULT 0,
    resolved_count INTEGER NOT NULL DEFAULT 0,
    unchanged_count INTEGER NOT NULL DEFAULT 0,
    severity_increased_count INTEGER NOT NULL DEFAULT 0,
    severity_decreased_count INTEGER NOT NULL DEFAULT 0,
    risk_increased_count INTEGER NOT NULL DEFAULT 0,
    risk_decreased_count INTEGER NOT NULL DEFAULT 0,
    identity_limitations TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_regression_comparisons_current_build_id
    ON regression_comparisons (current_build_id);
CREATE INDEX IF NOT EXISTS ix_regression_comparisons_baseline_build_id
    ON regression_comparisons (baseline_build_id);

CREATE TABLE IF NOT EXISTS regression_records (
    id UUID PRIMARY KEY,
    comparison_id UUID NOT NULL REFERENCES regression_comparisons(id),
    change_type VARCHAR(30) NOT NULL,
    finding_identity VARCHAR(255) NOT NULL,
    finding_id UUID,
    scanner VARCHAR(50) NOT NULL,
    title VARCHAR(255),
    baseline_severity VARCHAR(20),
    current_severity VARCHAR(20),
    baseline_risk_score DOUBLE PRECISION,
    current_risk_score DOUBLE PRECISION
);
CREATE INDEX IF NOT EXISTS ix_regression_records_comparison_id
    ON regression_records (comparison_id);
CREATE INDEX IF NOT EXISTS ix_regression_records_change_type
    ON regression_records (change_type);

CREATE TABLE IF NOT EXISTS policy_evaluations (
    id UUID PRIMARY KEY,
    build_id UUID,
    evaluation_status VARCHAR(30) NOT NULL,
    policy_version VARCHAR(100) NOT NULL,
    decision VARCHAR(30) NOT NULL,
    violations JSONB NOT NULL DEFAULT '[]'::jsonb,
    warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
    explanations JSONB NOT NULL DEFAULT '[]'::jsonb,
    raw_output JSONB,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_policy_evaluations_build_id ON policy_evaluations (build_id);

CREATE TABLE IF NOT EXISTS release_decisions (
    id UUID PRIMARY KEY,
    build_id UUID NOT NULL REFERENCES builds(id),
    decision VARCHAR(30) NOT NULL,
    reason TEXT NOT NULL,
    policy_version VARCHAR(100),
    risk_summary JSONB,
    regression_summary JSONB,
    evaluation_status VARCHAR(30) NOT NULL,
    policy_evaluation_id UUID REFERENCES policy_evaluations(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_release_decisions_build_id ON release_decisions (build_id);
CREATE INDEX IF NOT EXISTS ix_release_decisions_decision ON release_decisions (decision);

CREATE TABLE IF NOT EXISTS release_approval_events (
    id UUID PRIMARY KEY,
    decision_id UUID NOT NULL REFERENCES release_decisions(id),
    approval_status VARCHAR(30) NOT NULL,
    approver_identity VARCHAR(255) NOT NULL,
    comment TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS ix_release_approval_events_decision_id
    ON release_approval_events (decision_id);
