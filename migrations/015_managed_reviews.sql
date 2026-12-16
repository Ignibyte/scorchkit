-- One lease owns the cell. A unique sequence also arbitrates concurrent writers.
-- The original encrypted input owns the retention deadline for its review history.
CREATE TABLE team_review_events (
    name TEXT NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    run_id TEXT NOT NULL CHECK (run_id ~ '^[0-9a-f]{64}$'),
    sequence INTEGER NOT NULL CHECK (sequence BETWEEN 1 AND 128),
    revision INTEGER NOT NULL CHECK (revision BETWEEN 1 AND sequence),
    accepted BOOLEAN NOT NULL,
    artifact TEXT NOT NULL REFERENCES team_objects(object_id) ON DELETE CASCADE,
    digest TEXT NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    document BYTEA NOT NULL CHECK (octet_length(document) BETWEEN 1 AND 8192),
    PRIMARY KEY (name, sequence)
);
CREATE UNIQUE INDEX team_review_single_parent ON team_review_events(name, revision) WHERE accepted;
CREATE UNIQUE INDEX team_review_identity ON team_review_events(run_id) WHERE sequence=1;
CREATE INDEX team_review_retention ON team_review_events(artifact);
CREATE TRIGGER team_review_immutable BEFORE UPDATE ON team_review_events
FOR EACH ROW EXECUTE FUNCTION reject_team_audit_mutation();

CREATE FUNCTION protect_retained_review() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM team_objects WHERE object_id = OLD.artifact) THEN
        RAISE EXCEPTION 'retained review history is append-only';
    END IF;
    RETURN OLD;
END;
$$;

CREATE TRIGGER team_review_preserve BEFORE DELETE ON team_review_events
FOR EACH ROW EXECUTE FUNCTION protect_retained_review();
