CREATE TABLE IF NOT EXISTS target_relations (
    id BIGSERIAL PRIMARY KEY,
    task_id BIGINT NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    related_task_id BIGINT REFERENCES tasks(id) ON DELETE SET NULL,
    related_domain TEXT NOT NULL DEFAULT '',
    relation TEXT NOT NULL DEFAULT 'other',
    confidence TEXT NOT NULL DEFAULT 'medium',
    evidence TEXT NOT NULL DEFAULT '',
    approved_by_operator BOOLEAN NOT NULL DEFAULT true,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_target_relations_task ON target_relations(task_id);
