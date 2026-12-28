-- Delivery over the link (C10 "Configuration delivery"; dev-docs/
-- control-plane.md, "Delivery over the link"): per instance, what it
-- reported holding, the offer in flight, the last config_result, and
-- what holds back the next offer. Times are Unix milliseconds. No row:
-- nothing known yet. Digests here are not foreign keys: a daemon may
-- report a bundle this control plane no longer (or never) stored.
CREATE TABLE instance_delivery (
    instance_id           TEXT PRIMARY KEY REFERENCES instances (id),
    -- From hello's delivery, then each activated or unchanged result.
    -- Keeps its bundle stored; never grants a fetch (C10 rule 2).
    delivered_digest      TEXT,
    delivered_config_sets TEXT,    -- JSON [{name, version}]
    -- The active revision the daemon last reported (hello, a result, or
    -- the newest status at each 10 s flush);
    -- NULL: none active, or not known yet.
    revision              INTEGER,
    -- The outstanding config_offer: its envelope id, the link it went
    -- over, the digest, and when it ends as failed without a result
    -- (15 min plus 1 s per MiB of the bundle and its artifacts). Cleared
    -- by its result, its deadline, a newer offer, or the end of that
    -- link. Keeps its bundle stored; the only bundle in the instance's
    -- fetch scope (C10 rule 2).
    offer_id              TEXT,
    offer_link_id         TEXT,
    offer_digest          TEXT,
    offer_config_sets     TEXT,    -- JSON [{name, version}], delivered_config_sets once activated
    offered_at            INTEGER,
    offer_deadline        INTEGER,
    -- The last config_result that answered an offer.
    result_outcome        TEXT,
    result_digest         TEXT,
    result_revision       INTEGER,
    result_errors         TEXT,    -- JSON array of C3 ValidationError, at most 100, strings clipped
    result_errors_omitted INTEGER,
    result_replaced       TEXT,    -- JSON array of C3 Referrer, at most 100
    result_at             INTEGER,
    -- C10 rule 6: a digest rejected at a revision is not offered again
    -- until the revision differs (or instance redeliver clears it).
    rejected_digest       TEXT,
    rejected_revision     INTEGER,
    -- After failed: offered again at retry_at (1 min doubling to 1 h,
    -- each wait varied by up to 20 % either way).
    failed_digest         TEXT,
    failed_count          INTEGER,
    retry_at              INTEGER,
    -- shrike-cp instance redeliver: the next tick offers the desired
    -- bundle once more, superseding an outstanding offer. Cleared by
    -- that offer.
    redeliver_at          INTEGER
) STRICT;

-- The capabilities of the instance's latest hello (JSON array of
-- strings); NULL until it first links.
ALTER TABLE instances ADD COLUMN link_capabilities TEXT;

-- shrike-cp delivery pause: while paused_at is set, the serving process
-- makes no new offers (outstanding ones finish). One row at most.
CREATE TABLE delivery_control (
    id        INTEGER PRIMARY KEY CHECK (id = 1),
    paused_at INTEGER
) STRICT;
