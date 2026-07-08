-- AZTSL schema initialization
CREATE SCHEMA IF NOT EXISTS aztsl;

CREATE TABLE IF NOT EXISTS aztsl.access_decisions (
    id SERIAL PRIMARY KEY,
    trace_id UUID NOT NULL,
    user_id VARCHAR(255),
    username VARCHAR(255),
    source_ip INET,
    resource_path TEXT,
    http_method VARCHAR(10),
    risk_score INTEGER,
    risk_tier VARCHAR(20),
    decision VARCHAR(20),
    policy_id VARCHAR(255),
    created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_decisions_trace_id ON aztsl.access_decisions(trace_id);
CREATE INDEX IF NOT EXISTS idx_decisions_user_id ON aztsl.access_decisions(user_id);
CREATE INDEX IF NOT EXISTS idx_decisions_created_at ON aztsl.access_decisions(created_at);
