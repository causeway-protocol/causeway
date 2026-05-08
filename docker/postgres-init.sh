#!/usr/bin/env bash
# Create one logical database per operator (0..6).
#
# Postgres-init scripts run automatically on first start of the
# postgres container, after the cluster is initialised. The default
# database (`causeway_operator_0`) is already created by the image's
# POSTGRES_DB env var; this script creates the rest.

set -euo pipefail

for i in 1 2 3 4 5 6; do
    psql -v ON_ERROR_STOP=1 \
         --username "${POSTGRES_USER}" \
         --dbname "${POSTGRES_DB}" <<-SQL
        CREATE DATABASE causeway_operator_${i};
        GRANT ALL PRIVILEGES ON DATABASE causeway_operator_${i} TO ${POSTGRES_USER};
SQL
done

# Coordinator state (Sapling vaults, witness store, anchor cache).
psql -v ON_ERROR_STOP=1 \
     --username "${POSTGRES_USER}" \
     --dbname "${POSTGRES_DB}" <<-SQL
    CREATE DATABASE causeway_coordinator;
    GRANT ALL PRIVILEGES ON DATABASE causeway_coordinator TO ${POSTGRES_USER};
SQL

echo "Created causeway_operator_{0..6} + causeway_coordinator databases."
