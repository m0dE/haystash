#!/bin/sh
# Run by the Postgres image once, when its data volume is first created (later starts skip it).
# Creates the role the Haystash DB server connects as, haystash_server: it can log in, owns the
# "haystash" database and can create roles (the server creates its own API roles,
# hs_user_<project id> and hs_anon_<project id>), and is not a superuser. It is not named
# "haystash" on purpose: a role's default search_path starts with a schema of its own name, and
# "haystash" is the server's metadata schema, so tables created by hand as that role would land
# among the server's own.
# Changing HAYSTASH_DB_PASSWORD later does not change the role's password: do that with
# ALTER ROLE haystash_server PASSWORD '...' in psql.
if [ -z "${HAYSTASH_DB_PASSWORD:-}" ]; then
  echo "haystash-role: HAYSTASH_DB_PASSWORD is not set" >&2
  exit 1
fi
# The password is passed as a psql variable and quoted by psql (:'pw'), never pasted into SQL.
psql -v ON_ERROR_STOP=1 --no-psqlrc --username "$POSTGRES_USER" --dbname postgres \
  -v pw="$HAYSTASH_DB_PASSWORD" <<'SQL'
CREATE ROLE haystash_server LOGIN CREATEROLE NOSUPERUSER PASSWORD :'pw';
CREATE DATABASE haystash OWNER haystash_server;
SQL
