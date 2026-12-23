#!/bin/sh
# Runs the end-to-end tests against a throwaway Postgres and mail catcher that are removed afterwards.
set -eu
cd "$(dirname "$0")/.."

POSTGRES_PORT="${TEST_POSTGRES_PORT:-3846}"
MAILPIT_PORT="${TEST_MAILPIT_PORT:-3847}"
SMTP_PORT="${TEST_SMTP_PORT:-3848}"
POSTGRES="signin-test-postgres-$$"
MAILPIT="signin-test-mailpit-$$"

trap 'docker rm -f "$POSTGRES" "$MAILPIT" >/dev/null 2>&1' EXIT INT TERM
docker run -d --name "$MAILPIT" \
  -p "127.0.0.1:$MAILPIT_PORT:8025" -p "127.0.0.1:$SMTP_PORT:1025" \
  axllent/mailpit:v1.33.0@sha256:9b3a463be15354c0f0eba91697d80e3e0d8a5623ef0e627cacc836bc17fd5231 >/dev/null
docker run -d --name "$POSTGRES" -p "127.0.0.1:$POSTGRES_PORT:5432" \
  --tmpfs /var/lib/postgresql \
  -e PGDATA=/var/lib/postgresql/test \
  -e POSTGRES_PASSWORD=test-only \
  "${TEST_POSTGRES_IMAGE:-postgres:18-alpine@sha256:10a5c69a83035ab5239f5620d708520e8b28f5aa1f2b20143e6024532edadfb5}" >/dev/null

tries=0
until docker exec "$POSTGRES" pg_isready -q -h 127.0.0.1 -U postgres; do
  tries=$((tries + 1))
  [ "$tries" -lt 60 ] || { docker logs "$POSTGRES"; exit 1; }
  sleep 1
done

# The server's own login: it may make its schema, and nothing else.
docker exec "$POSTGRES" psql -U postgres -q \
  -c "create role signin login password 'test-only'" \
  -c "create role app_owner login password 'test-only'" \
  -c "create database app owner app_owner" -c "grant create on database app to signin"

export TEST_DATABASE_URL="postgres://signin:test-only@127.0.0.1:$POSTGRES_PORT/app"
export TEST_APP_DATABASE_URL="postgres://app_owner:test-only@127.0.0.1:$POSTGRES_PORT/app"
export TEST_MAILPIT_URL="http://127.0.0.1:$MAILPIT_PORT"
export TEST_SMTP_URL="smtp://127.0.0.1:$SMTP_PORT"
bun test --timeout 20000 server/test "$@"
