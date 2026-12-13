-- Base de datos del servicio de autenticación (auth-service).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE TABLE roles (
    id      SMALLINT PRIMARY KEY,
    nombre  VARCHAR(20) NOT NULL UNIQUE CHECK (nombre IN ('admin', 'gestor'))
);

INSERT INTO roles (id, nombre) VALUES (1, 'admin'), (2, 'gestor');

CREATE TABLE usuarios (
    id                   UUID PRIMARY KEY,
    email                VARCHAR(255) NOT NULL UNIQUE CHECK (email = lower(email)),
    password_hash        TEXT NOT NULL,                       -- Argon2id, nunca la contraseña
    rol_id               SMALLINT NOT NULL REFERENCES roles (id),
    categoria_id         INT,                                 -- referencia lógica a db_reports.categorias
    mfa_secreto_cifrado  BYTEA,                               -- secreto TOTP cifrado con AES-256-GCM
    mfa_activo           BOOLEAN NOT NULL DEFAULT false,
    intentos_fallidos    SMALLINT NOT NULL DEFAULT 0 CHECK (intentos_fallidos >= 0),
    bloqueado_hasta      TIMESTAMPTZ,
    activo               BOOLEAN NOT NULL DEFAULT true,
    -- Un gestor siempre pertenece a una categoría; un administrador no.
    CHECK ((rol_id = 2 AND categoria_id IS NOT NULL) OR (rol_id = 1 AND categoria_id IS NULL))
);

CREATE TABLE refresh_tokens (
    id          UUID PRIMARY KEY,
    usuario_id  UUID NOT NULL REFERENCES usuarios (id) ON DELETE CASCADE,
    token_hash  CHAR(64) NOT NULL UNIQUE,                     -- SHA-256 del token, nunca el token
    expira_en   TIMESTAMPTZ NOT NULL,
    revocado    BOOLEAN NOT NULL DEFAULT false
);

CREATE INDEX idx_refresh_usuario ON refresh_tokens (usuario_id);

-- Permisos mínimos del servicio: no puede borrar usuarios ni tocar los roles.
GRANT USAGE ON SCHEMA public TO auth_user;
GRANT SELECT ON roles TO auth_user;
GRANT SELECT, INSERT, UPDATE ON usuarios TO auth_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON refresh_tokens TO auth_user;
