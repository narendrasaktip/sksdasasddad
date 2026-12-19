-- Optional operator-provided engagement authorization context per task: the
-- legal/scope basis injected into the planner/worker system prompt so an
-- authorized penetration test is presented with its authorization (client,
-- scope, authorization reference, rules of engagement). Empty = not provided.
CREATE TABLE IF NOT EXISTS task_authorization (
    task_id    BIGINT PRIMARY KEY REFERENCES tasks(id) ON DELETE CASCADE,
    context    TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
