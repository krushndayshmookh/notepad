#!/usr/bin/env bash
# First-time setup, run on the k3s node. Creates the Postgres role and database "notepad"
# in the shared Postgres (default/postgres) and writes secrets/notepad.env.
# Refuses to run when secrets/notepad.env already exists. Prints no secrets.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
ENV_FILE=secrets/notepad.env
[[ -f "$ENV_FILE" ]] && { echo "bootstrap: $ENV_FILE exists, nothing to do" >&2; exit 0; }
PG="kubectl -n ${PG_NS:-default} exec -i ${PG_TARGET:-deploy/postgres} -- psql -U ${PG_SUPERUSER:-postgres} -v ON_ERROR_STOP=1 -q"
db_pw="$(openssl rand -hex 24)"
app_pw="$(openssl rand -base64 18 | tr -d '/+=')"
{
  printf "set log_statement = 'none';\nset log_min_error_statement = 'panic';\n"
  printf 'do $do$ begin\n'
  printf "  if not exists (select from pg_roles where rolname = 'notepad') then create role notepad login; end if;\n"
  printf 'end $do$;\n'
  printf "alter role notepad with login password '%s';\n" "$db_pw"
  printf "select 'create database notepad owner notepad' where not exists (select from pg_database where datname = 'notepad') \\\\gexec\n"
  printf '\\connect notepad\n'
  printf 'grant all on schema public to notepad;\n'
} | $PG -d postgres >/dev/null
umask 077
mkdir -p secrets
printf 'DATABASE_URL=postgres://notepad:%s@postgres.default.svc:5432/notepad\nNOTEPAD_PASSWORD=%s\n' "$db_pw" "$app_pw" > "$ENV_FILE"
echo "bootstrap: database ready, wrote $ENV_FILE"
