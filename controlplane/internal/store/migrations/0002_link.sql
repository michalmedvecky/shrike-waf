-- The link (C10, "Messages"; enrolment rule 12): which link is open, the
-- last contact and status, and the sticky conflict of cloned instances.
-- Times are Unix milliseconds.

-- link_id: the open link (a ULID per upgrade), NULL when none is open.
-- Writes about a link name it, so a link that ended late never clears
-- the state of the link that superseded it.
ALTER TABLE instances ADD COLUMN link_id TEXT;
ALTER TABLE instances ADD COLUMN link_source TEXT;
ALTER TABLE instances ADD COLUMN link_opened_at INTEGER;
-- The last frame the control plane received (written at hello, status,
-- close, and every 10 s while the link is open).
ALTER TABLE instances ADD COLUMN last_contact_at INTEGER;
-- The C3 Status of the last status message (JSON), when it arrived, and
-- the daemon's clock minus the control plane's at that moment.
ALTER TABLE instances ADD COLUMN last_status TEXT;
ALTER TABLE instances ADD COLUMN last_status_at INTEGER;
ALTER TABLE instances ADD COLUMN clock_offset_ms INTEGER;
-- conflict_at set: every link is closed with 4009 until the operator
-- clears it or the instance is re-enrolled. The two source addresses of
-- the links that made it.
ALTER TABLE instances ADD COLUMN conflict_at INTEGER;
ALTER TABLE instances ADD COLUMN conflict_source_a TEXT;
ALTER TABLE instances ADD COLUMN conflict_source_b TEXT;
