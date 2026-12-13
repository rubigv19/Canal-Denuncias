-- Base de datos del servicio de adjuntos (files-service).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE TABLE adjuntos (
    id              UUID PRIMARY KEY,
    denuncia_id     UUID NOT NULL,                            -- referencia lógica a db_reports.denuncias
    nombre_cifrado  BYTEA NOT NULL,                           -- nombre original cifrado
    tipo_mime       VARCHAR(100) NOT NULL
                    CHECK (tipo_mime IN ('image/jpeg', 'image/png', 'application/pdf')),
    tamano_bytes    INT NOT NULL CHECK (tamano_bytes > 0 AND tamano_bytes <= 10485760),
    ruta_fichero    VARCHAR(255) NOT NULL UNIQUE,             -- nombre aleatorio en el volumen
    sha256          CHAR(64) NOT NULL
);

CREATE INDEX idx_adjuntos_denuncia ON adjuntos (denuncia_id);

GRANT USAGE ON SCHEMA public TO files_user;
GRANT SELECT, INSERT, DELETE ON adjuntos TO files_user;
