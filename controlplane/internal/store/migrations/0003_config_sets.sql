-- Config sets, artifacts and the desired bundle of every instance (C10,
-- "Configuration delivery"; dev-docs/control-plane.md, "Config sets and
-- bundles"). Times are Unix milliseconds.

-- A deleted set keeps its row (deleted_at set, resources emptied), so a
-- set created again under the same name continues its version numbers
-- and a (name, version) pair never means two contents.
CREATE TABLE config_sets (
    name       TEXT PRIMARY KEY,
    version    INTEGER NOT NULL CHECK (version >= 1),
    select_all INTEGER NOT NULL CHECK (select_all IN (0, 1)),
    selector   TEXT NOT NULL,          -- JSON object of label equalities; {} and not all: selects nothing
    resources  TEXT NOT NULL,          -- canonical JSON array of C3 resources, by kind then name
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    deleted_at INTEGER
) STRICT;

-- sha256: artifacts the control plane holds; the bytes are files in the
-- artifacts directory beside the database.
CREATE TABLE artifacts (
    ref        TEXT PRIMARY KEY,
    size_bytes INTEGER NOT NULL CHECK (size_bytes BETWEEN 1 AND 268435456),
    created_at INTEGER NOT NULL
) STRICT;

-- Which live config set references which artifact. The foreign key also
-- refuses deleting a referenced artifact.
CREATE TABLE config_set_artifacts (
    config_set TEXT NOT NULL REFERENCES config_sets (name),
    ref        TEXT NOT NULL REFERENCES artifacts (ref),
    PRIMARY KEY (config_set, ref)
) STRICT;

CREATE INDEX config_set_artifacts_ref ON config_set_artifacts (ref);

-- Bundles by digest: body is the exact bytes, artifacts a JSON array of
-- the sha256 refs it lists. Rows no instance desires are removed.
CREATE TABLE bundles (
    digest    TEXT PRIMARY KEY,
    body      BLOB NOT NULL,
    artifacts TEXT NOT NULL
) STRICT;

-- The desired delivery of each instance, rewritten whenever config sets,
-- selectors or the instance's labels change. No row: state none.
CREATE TABLE instance_bundles (
    instance_id TEXT PRIMARY KEY REFERENCES instances (id),
    state       TEXT NOT NULL CHECK (state IN ('none', 'ready', 'conflict', 'too_large')),
    digest      TEXT REFERENCES bundles (digest),
    size_bytes  INTEGER NOT NULL,      -- ready, too_large: the bundle's size; else 0
    config_sets TEXT NOT NULL,         -- JSON [{name, version}] of the sets selecting it
    conflicts   TEXT NOT NULL,         -- JSON [{kind, name, config_sets}]; [] unless conflict
    CHECK ((state = 'ready') = (digest IS NOT NULL))
) STRICT;

CREATE INDEX instance_bundles_digest ON instance_bundles (digest);
