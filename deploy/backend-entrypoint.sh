#!/bin/sh
# Wait for the database to become resolvable/ready before running migrations,
# then hand off to uvicorn. This avoids a hard crash when the db container is
# briefly unavailable during a fresh compose network bring-up.
set -e

attempt=0
until alembic upgrade head; do
  attempt=$((attempt + 1))
  if [ "$attempt" -ge 30 ]; then
    echo "alembic upgrade failed after ${attempt} attempts" >&2
    exit 1
  fi
  echo "waiting for database (attempt ${attempt})" >&2
  sleep 2
done

exec uvicorn app.main:app --host 0.0.0.0 --port 8000
