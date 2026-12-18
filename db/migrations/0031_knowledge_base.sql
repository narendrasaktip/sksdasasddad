-- Two-layer knowledge base (RAG): global shared library + per-task documents.
-- The vector chunk layer (knowledge_chunks, pgvector) is created best-effort in
-- Go (ensureKnowledgeVectorSchema) because CREATE EXTENSION vector needs a
-- superuser to have preinstalled the extension; absent it, retrieval degrades
-- to keyword (ILIKE) search and startup is never blocked.

CREATE TABLE IF NOT EXISTS knowledge_docs (
    id         BIGSERIAL PRIMARY KEY,
    scope      TEXT   NOT NULL DEFAULT 'global',
    task_id    BIGINT REFERENCES tasks(id) ON DELETE CASCADE,
    category   TEXT   NOT NULL DEFAULT '',
    title      TEXT   NOT NULL DEFAULT '',
    content    TEXT   NOT NULL DEFAULT '',
    source     TEXT   NOT NULL DEFAULT 'manual',
    file_name  TEXT   NOT NULL DEFAULT '',
    bytes      BIGINT NOT NULL DEFAULT 0,
    indexed    BOOLEAN NOT NULL DEFAULT false,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_knowledge_docs_scope ON knowledge_docs(scope);
CREATE INDEX IF NOT EXISTS idx_knowledge_docs_task ON knowledge_docs(task_id);
CREATE INDEX IF NOT EXISTS idx_knowledge_docs_cat ON knowledge_docs(category);
DROP TRIGGER IF EXISTS trg_knowledge_docs_updated ON knowledge_docs;
CREATE TRIGGER trg_knowledge_docs_updated BEFORE UPDATE ON knowledge_docs
    FOR EACH ROW EXECUTE FUNCTION set_updated_at();

CREATE TABLE IF NOT EXISTS knowledge_retrieval_logs (
    id         BIGSERIAL PRIMARY KEY,
    task_id    BIGINT,
    agent_key  TEXT   NOT NULL DEFAULT '',
    query      TEXT   NOT NULL DEFAULT '',
    scope      TEXT   NOT NULL DEFAULT '',
    mode       TEXT   NOT NULL DEFAULT '',
    top_k      INT    NOT NULL DEFAULT 0,
    hits       INT    NOT NULL DEFAULT 0,
    doc_ids    BIGINT[] NOT NULL DEFAULT '{}',
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_knowledge_logs_created ON knowledge_retrieval_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_knowledge_logs_task ON knowledge_retrieval_logs(task_id);

CREATE TABLE IF NOT EXISTS knowledge_config (
    id         INT PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    enabled    BOOLEAN NOT NULL DEFAULT false,
    base_url   TEXT NOT NULL DEFAULT '',
    model      TEXT NOT NULL DEFAULT '',
    api_key    TEXT NOT NULL DEFAULT '',
    dim        INT  NOT NULL DEFAULT 1024,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
INSERT INTO knowledge_config (id) VALUES (1) ON CONFLICT (id) DO NOTHING;
