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
COMMIT;
