#!/bin/bash
# Runs once on empty Postgres volume. Creates LOGIN role omnivigil_app (NOBYPASSRLS).
# Table owner (POSTGRES_USER) remains for migrate only. See docs/runbooks/assert-app-role.md.
set -euo pipefail
: "${OMNIVIGIL_APP_PASSWORD:?OMNIVIGIL_APP_PASSWORD is required for compose init}"
: "${POSTGRES_USER:?}"
: "${POSTGRES_DB:?}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<EOSQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'omnivigil_app') THEN
    CREATE ROLE omnivigil_app LOGIN PASSWORD '${OMNIVIGIL_APP_PASSWORD}'
      NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  ELSE
    ALTER ROLE omnivigil_app WITH LOGIN PASSWORD '${OMNIVIGIL_APP_PASSWORD}'
      NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE NOINHERIT;
  END IF;
END
\$\$;
GRANT CONNECT ON DATABASE ${POSTGRES_DB} TO omnivigil_app;
EOSQL
