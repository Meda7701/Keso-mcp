BEGIN;

CREATE TABLE api_tokens (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name text NOT NULL,
    hash_sha256 bytea NOT NULL UNIQUE,
    scopes jsonb NOT NULL DEFAULT '[]'::jsonb,
    created_at timestamptz NOT NULL DEFAULT now(),
    revoked_at timestamptz,
    CONSTRAINT api_tokens_hash_sha256_length CHECK (octet_length(hash_sha256) = 32),
    CONSTRAINT api_tokens_scopes_is_array CHECK (jsonb_typeof(scopes) = 'array'),
    CONSTRAINT api_tokens_revocation_order CHECK (revoked_at IS NULL OR revoked_at >= created_at)
);

CREATE TABLE audit_log (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    prev_hash bytea,
    hash bytea NOT NULL UNIQUE,
    actor text NOT NULL,
    action text NOT NULL,
    tool_id text,
    payload jsonb NOT NULL DEFAULT '{}'::jsonb,
    ts timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT audit_log_prev_hash_length CHECK (prev_hash IS NULL OR octet_length(prev_hash) = 32),
    CONSTRAINT audit_log_hash_length CHECK (octet_length(hash) = 32),
    CONSTRAINT audit_log_payload_is_object CHECK (jsonb_typeof(payload) = 'object')
);

CREATE INDEX audit_log_ts_idx ON audit_log (ts);
CREATE INDEX audit_log_tool_id_ts_idx ON audit_log (tool_id, ts) WHERE tool_id IS NOT NULL;

CREATE TABLE config (
    key text PRIMARY KEY,
    value jsonb NOT NULL
);

COMMIT;
