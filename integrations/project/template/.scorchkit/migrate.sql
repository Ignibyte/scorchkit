BEGIN;
DO $migration$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'nobody') THEN
    CREATE ROLE nobody LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
  END IF;
END
$migration$;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA IF NOT EXISTS review AUTHORIZATION nobody;
CREATE TABLE IF NOT EXISTS public.project_identity (
    singleton boolean PRIMARY KEY CHECK (singleton),
    uid text NOT NULL
);
INSERT INTO public.project_identity VALUES (true, :'project') ON CONFLICT DO NOTHING;
SELECT 1 / (uid = :'project')::int FROM public.project_identity;
GRANT SELECT ON public.project_identity TO nobody;
-- Old engines ignore these additive tables. Only pending approvals can be removed.
CREATE TABLE IF NOT EXISTS review.footprints (
    revision integer PRIMARY KEY CHECK (revision BETWEEN 1 AND 128),
    identity text UNIQUE NOT NULL,
    approval_hash text UNIQUE NOT NULL,
    checksum text NOT NULL,
    snapshot jsonb NOT NULL CHECK (octet_length(snapshot::text) <= 32768)
);
CREATE TABLE IF NOT EXISTS review.footprint_previews (
    approval_hash text PRIMARY KEY,
    identity text NOT NULL,
    expires timestamptz NOT NULL
);
-- Sequence numbers are internal. Legacy and restored events have no local measurement receipt.
CREATE TABLE IF NOT EXISTS review.inventory_measurements (
    sequence bigint PRIMARY KEY,
    checksum text NOT NULL
);
GRANT SELECT, INSERT ON review.footprints, review.inventory_measurements TO nobody;
GRANT SELECT, INSERT, DELETE ON review.footprint_previews TO nobody;
-- A start is durable before the worker runs. A terminal result is append-only.
CREATE TABLE IF NOT EXISTS review.worker_attempts (
    ordinal bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id text UNIQUE NOT NULL,
    data jsonb NOT NULL CHECK (octet_length(data::text) <= 4096),
    checksum text NOT NULL
);
CREATE TABLE IF NOT EXISTS review.worker_outcomes (
    request_id text PRIMARY KEY REFERENCES review.worker_attempts(request_id),
    data jsonb NOT NULL CHECK (octet_length(data::text) <= 4096),
    checksum text NOT NULL
);
GRANT SELECT, INSERT ON review.worker_attempts, review.worker_outcomes TO nobody;
GRANT USAGE ON SEQUENCE review.worker_attempts_ordinal_seq TO nobody;
CREATE TABLE IF NOT EXISTS review.reviews (
    id text PRIMARY KEY,
    plan jsonb NOT NULL CHECK (octet_length(plan::text) <= 32768),
    opened bigint NOT NULL,
    identity text NOT NULL
);
CREATE TABLE IF NOT EXISTS review.review_events (
    review_id text REFERENCES review.reviews(id),
    ordinal integer CHECK (ordinal BETWEEN 1 AND 128),
    data jsonb NOT NULL CHECK (octet_length(data::text) <= 2048),
    identity text NOT NULL,
    PRIMARY KEY (review_id,ordinal)
);
GRANT SELECT, INSERT ON review.reviews, review.review_events TO nobody;
CREATE TABLE IF NOT EXISTS public.operator_binding (
    singleton boolean PRIMARY KEY CHECK (singleton), digest text NOT NULL
);
INSERT INTO public.operator_binding VALUES (true, :'operator') ON CONFLICT DO NOTHING;
SELECT 1 / (digest = :'operator')::int FROM public.operator_binding;
GRANT SELECT ON public.operator_binding TO nobody;
CREATE TABLE IF NOT EXISTS review.managed (
    review_id text PRIMARY KEY REFERENCES review.reviews(id),
    data jsonb NOT NULL CHECK (octet_length(data::text) <= 131072),
    checksum text NOT NULL
);
CREATE TABLE IF NOT EXISTS review.decisions (
    ordinal bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    review_id text NOT NULL,
    event jsonb NOT NULL CHECK (octet_length(event::text) <= 2048),
    checksum text NOT NULL
);
CREATE INDEX IF NOT EXISTS decision_review ON review.decisions(review_id,ordinal);
GRANT SELECT, INSERT, UPDATE ON review.managed TO nobody;
GRANT SELECT, INSERT ON review.decisions TO nobody;
GRANT USAGE ON SEQUENCE review.decisions_ordinal_seq TO nobody;
-- One private, bounded set of hashed report identifiers per exact content digest.
CREATE TABLE IF NOT EXISTS review.report_sources (
    digest text PRIMARY KEY CHECK (length(digest)=64),
    identifiers jsonb NOT NULL CHECK (octet_length(identifiers::text) <= 9216)
);
GRANT SELECT, INSERT ON review.report_sources TO nobody;
-- Append-only references to independently replayed, scoped repair checkpoints.
CREATE TABLE IF NOT EXISTS review.rechecks (
    ordinal bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    chain text NOT NULL CHECK (length(chain)=64),
    decision text UNIQUE NOT NULL CHECK (length(decision)=64),
    data jsonb NOT NULL CHECK (octet_length(data::text) <= 4096)
);
CREATE INDEX IF NOT EXISTS recheck_head ON review.rechecks(chain,ordinal);
GRANT SELECT, INSERT ON review.rechecks TO nobody;
GRANT USAGE ON SEQUENCE review.rechecks_ordinal_seq TO nobody;
-- Consent and withdrawal are separate, immutable events. No excerpt bytes or operator keys.
CREATE TABLE IF NOT EXISTS review.disclosures (
    review_id text REFERENCES review.reviews(id),
    approval text NOT NULL CHECK(length(approval)=64),
    withdrawn boolean NOT NULL,
    recorded bigint NOT NULL,
    PRIMARY KEY (review_id,approval,withdrawn)
);
GRANT SELECT, INSERT ON review.disclosures TO nobody;
-- Append-only, checksum-chained record of engine-authorized reconnaissance runs.
-- Each row re-derives authorization from the engagement; the chain detects tampering.
CREATE TABLE IF NOT EXISTS review.recon_runs (
    ordinal bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    request_id text UNIQUE NOT NULL,
    data jsonb NOT NULL CHECK (octet_length(data::text) <= 8192),
    checksum text NOT NULL
);
GRANT SELECT, INSERT ON review.recon_runs TO nobody;
GRANT USAGE ON SEQUENCE review.recon_runs_ordinal_seq TO nobody;
COMMIT;
