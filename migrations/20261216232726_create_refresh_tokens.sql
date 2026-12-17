-- +goose Up
CREATE TABLE refresh_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    token_hash TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,

    CHECK (expires_at > created_at)
);

CREATE INDEX refresh_tokens_session_id_idx
    ON refresh_tokens (session_id);

CREATE UNIQUE INDEX refresh_tokens_one_current_per_session_idx
    ON refresh_tokens (session_id)
    WHERE used_at IS NULL AND revoked_at IS NULL;

-- +goose Down
DROP TABLE refresh_tokens;