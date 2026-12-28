-- Delivery over the link (C10 "Configuration delivery"; dev-docs/
-- control-plane.md, "Delivery over the link"): per instance, what it
-- reported holding, the offer in flight, the last config_result, and
-- what holds back the next offer. Times are Unix milliseconds. No row:
-- nothing known yet. Digests here are not foreign keys: a daemon may
-- report a bundle this control plane no longer (or never) stored.
CREATE TABLE instance_delivery (
    instance_id           TEXT PRIMARY KEY REFERENCES instances (id),
    -- From hello's delivery, then each activated or unchanged result.
    delivered_digest      TEXT,
    delivered_config_sets TEXT,    -- JSON [{name, version}]
    -- The active revision the daemon last reported (hello or result);
    -- NULL: none active, or not known yet.
    revision              INTEGER,
    -- The outstanding config_offer: its envelope id, the link it went
    -- over, the digest. Cleared by its result, a newer offer, or the end
    -- of that link. Keeps its bundle stored and in the instance's scope.
    offer_id              TEXT,
    offer_link_id         TEXT,
    offer_digest          TEXT,
    offered_at            INTEGER,
    -- The last config_result that answered an offer.
    result_outcome        TEXT,
    result_digest         TEXT,
    result_revision       INTEGER,
    result_errors         TEXT,    -- JSON array of C3 ValidationError, at most 100, strings clipped
    result_errors_omitted INTEGER,
    result_replaced       TEXT,    -- JSON array of C3 Referrer
    result_at             INTEGER,
    -- C10 rule 6: a digest rejected at a revision is not offered again
    -- until the revision differs (or instance redeliver clears it).
    rejected_digest       TEXT,
    rejected_revision     INTEGER,
    -- After failed: offered again at retry_at (1 min doubling to 1 h).
    failed_digest         TEXT,
    failed_count          INTEGER,
    retry_at              INTEGER
) STRICT;
