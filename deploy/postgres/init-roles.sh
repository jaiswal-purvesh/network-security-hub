#!/bin/sh
# Runs once, when the database volume is empty. Two accounts: the owner runs migrations, the
# application account only gets the rights the migrations grant it.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v owner_pw="$NSH_DB_OWNER_PASSWORD" -v app_pw="$NSH_DB_APP_PASSWORD" <<'SQL'
CREATE ROLE nsh_owner LOGIN PASSWORD :'owner_pw';
CREATE ROLE nsh_app LOGIN PASSWORD :'app_pw';
CREATE DATABASE nsh OWNER nsh_owner ENCODING 'UTF8' TEMPLATE template0;
REVOKE ALL ON DATABASE nsh FROM PUBLIC;
GRANT CONNECT ON DATABASE nsh TO nsh_app;
SQL
