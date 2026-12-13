#!/bin/bash
# Script de inicialización de PostgreSQL.
# Se ejecuta automáticamente la primera vez que arranca el contenedor "db"
# (carpeta /docker-entrypoint-initdb.d). Crea un usuario y una base de datos
# por microservicio, con las contraseñas leídas de los Docker secrets.
set -euo pipefail

SECRETS_DIR="${SECRETS_DIR:-/run/secrets}"
SQL_DIR="$(dirname "$0")/sql"
PGUSER_ADMIN="${POSTGRES_USER:-postgres}"

leer_secreto() {
    tr -d '\r\n' < "${SECRETS_DIR}/$1"
}

AUTH_PW="$(leer_secreto db_auth_password)"
REPORTS_PW="$(leer_secreto db_reports_password)"
FILES_PW="$(leer_secreto db_files_password)"

echo "Creando usuarios y bases de datos..."
psql -v ON_ERROR_STOP=1 --username "$PGUSER_ADMIN" --dbname postgres \
    -v auth_pw="$AUTH_PW" -v reports_pw="$REPORTS_PW" -v files_pw="$FILES_PW" \
    -f "$SQL_DIR/00_usuarios_y_bases.sql"

echo "Creando tablas de db_auth..."
psql -v ON_ERROR_STOP=1 --username "$PGUSER_ADMIN" --dbname db_auth -f "$SQL_DIR/10_db_auth.sql"

echo "Creando tablas de db_reports..."
psql -v ON_ERROR_STOP=1 --username "$PGUSER_ADMIN" --dbname db_reports -f "$SQL_DIR/20_db_reports.sql"

echo "Creando tablas de db_files..."
psql -v ON_ERROR_STOP=1 --username "$PGUSER_ADMIN" --dbname db_files -f "$SQL_DIR/30_db_files.sql"

echo "Base de datos inicializada."
