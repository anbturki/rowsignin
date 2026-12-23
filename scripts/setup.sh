#!/bin/sh
# Writes the .env the quickstart runs with, each secret random. Never overwrites one.
set -eu
target="${1:-$(dirname "$0")/../.env}"

if [ -e "$target" ]; then
  echo "$target already exists, left as it is"
  exit 0
fi

random_hex() {
  od -An -tx1 -N "$1" /dev/urandom | tr -d ' \n'
}

umask 077
cat >"$target" <<ENV
POSTGRES_PASSWORD=$(random_hex 24)
AUTH_DB_PASSWORD=$(random_hex 24)
AUTH_ENCRYPTION_KEY=$(random_hex 32)
AUTH_SECRET_KEY=$(random_hex 32)
ENV
echo "wrote $target"
