-- Instances and enrolment tokens (C10, "Enrolment and the credential").
-- Only SHA-256 hashes of tokens and secrets are stored. Times are Unix
-- milliseconds.

CREATE TABLE instances (
    id            TEXT PRIMARY KEY,
    name          TEXT NOT NULL,
    labels        TEXT NOT NULL, -- JSON object
    version       TEXT NOT NULL,
    build_commit  TEXT NOT NULL,
    secret_sha256 BLOB,          -- NULL once revoked
    created_at    INTEGER NOT NULL,
    enrolled_at   INTEGER NOT NULL,
    revoked_at    INTEGER
) STRICT;

CREATE TABLE enrolment_tokens (
    id           TEXT PRIMARY KEY,
    token_sha256 BLOB NOT NULL UNIQUE,
    instance_id  TEXT REFERENCES instances (id), -- set: re-enrols that instance
    uses_allowed INTEGER NOT NULL CHECK (uses_allowed >= 1),
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    revoked_at   INTEGER,
    -- C10 enrolment rule 1: a token for an existing instance is single use.
    CHECK (instance_id IS NULL OR uses_allowed = 1)
) STRICT;

CREATE TABLE token_uses (
    token_id      TEXT NOT NULL REFERENCES enrolment_tokens (id),
    instance_id   TEXT NOT NULL REFERENCES instances (id),
    secret_sha256 BLOB NOT NULL, -- answers a retry with the same secret
    used_at       INTEGER NOT NULL,
    source        TEXT NOT NULL,
    PRIMARY KEY (token_id, instance_id)
) STRICT;

CREATE INDEX token_uses_instance ON token_uses (instance_id, used_at);
