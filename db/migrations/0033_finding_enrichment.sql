-- AI-generated / human-edited structured finding enrichment: an overlay on a raw
-- finding node keyed by exploration node id (the node payload is never mutated).
-- Shared by the findings page and any report pipeline.

CREATE TABLE IF NOT EXISTS finding_enrichment (
    node_id       BIGINT PRIMARY KEY,
    name          TEXT NOT NULL DEFAULT '',
    target        TEXT NOT NULL DEFAULT '',
    module        TEXT NOT NULL DEFAULT '',
    severity      TEXT NOT NULL DEFAULT '',
    status        TEXT NOT NULL DEFAULT 'open',
    cvss_score    REAL NOT NULL DEFAULT 0,
    cvss_vector   TEXT NOT NULL DEFAULT '',
    cvss_metrics  JSONB NOT NULL DEFAULT '{}'::jsonb,
    description   JSONB NOT NULL DEFAULT '[]'::jsonb,
    test_process  JSONB NOT NULL DEFAULT '[]'::jsonb,
    risk_analysis JSONB NOT NULL DEFAULT '[]'::jsonb,
    remediation   JSONB NOT NULL DEFAULT '[]'::jsonb,
    source        TEXT NOT NULL DEFAULT 'ai',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_finding_enrichment_status ON finding_enrichment(status);
