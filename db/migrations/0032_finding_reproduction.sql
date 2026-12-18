-- Structured reproduction recipe captured by the agent at report time
-- (entry_point/prerequisites/steps, each step linked to a real traffic exchange).
ALTER TABLE findings ADD COLUMN IF NOT EXISTS reproduction JSONB;
