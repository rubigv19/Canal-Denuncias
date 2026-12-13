-- Base de datos del servicio de denuncias (reports-service).
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

CREATE TABLE categorias (
    id      SERIAL PRIMARY KEY,
    nombre  VARCHAR(50) NOT NULL UNIQUE
);

INSERT INTO categorias (nombre) VALUES
    ('Acoso laboral o sexual'),
    ('Fraude o corrupción'),
    ('Seguridad y salud laboral'),
    ('Protección de datos'),
    ('Otros incumplimientos');

-- No existe ninguna columna para IP, navegador, hora exacta ni identidad del informante.
CREATE TABLE denuncias (
    id                   UUID PRIMARY KEY,
    codigo_hash          CHAR(64) NOT NULL UNIQUE,            -- HMAC-SHA256 del código de seguimiento
    categoria_id         INT NOT NULL REFERENCES categorias (id),
    titulo_cifrado       BYTEA NOT NULL,                      -- AES-256-GCM
    descripcion_cifrada  BYTEA NOT NULL,                      -- AES-256-GCM
    contenido_sha256     CHAR(64) NOT NULL,                   -- huella que recibe el informante como acuse
    estado               VARCHAR(20) NOT NULL DEFAULT 'recibida'
                         CHECK (estado IN ('recibida', 'en_investigacion', 'resuelta', 'archivada')),
    fecha_recepcion      DATE NOT NULL DEFAULT CURRENT_DATE,  -- solo el día, sin hora
    gestor_asignado_id   UUID                                 -- referencia lógica a db_auth.usuarios
);

CREATE INDEX idx_denuncias_categoria ON denuncias (categoria_id);

CREATE TABLE mensajes (
    id              BIGSERIAL PRIMARY KEY,                    -- da el orden de la conversación
    denuncia_id     UUID NOT NULL REFERENCES denuncias (id) ON DELETE CASCADE,
    autor_tipo      VARCHAR(10) NOT NULL CHECK (autor_tipo IN ('informante', 'gestor')),
    gestor_id       UUID,
    cuerpo_cifrado  BYTEA NOT NULL,
    fecha           DATE NOT NULL DEFAULT CURRENT_DATE,
    CHECK ((autor_tipo = 'gestor') = (gestor_id IS NOT NULL))
);

CREATE INDEX idx_mensajes_denuncia ON mensajes (denuncia_id);

-- Registro de auditoría encadenado: cada entrada guarda el hash de la anterior.
-- Sin clave foránea a denuncias para que se conserve aunque una denuncia se suprima.
CREATE TABLE auditoria (
    id             BIGSERIAL PRIMARY KEY,
    usuario_id     UUID NOT NULL,
    accion         VARCHAR(40) NOT NULL,
    denuncia_id    UUID,
    fecha          TIMESTAMPTZ NOT NULL,
    hash_anterior  CHAR(64) NOT NULL,
    hash           CHAR(64) NOT NULL UNIQUE
);

-- Defensa en profundidad: ni siquiera el propietario puede modificar o borrar la auditoría.
CREATE FUNCTION impedir_cambios_auditoria() RETURNS trigger AS $$
BEGIN
    RAISE EXCEPTION 'El registro de auditoría no se puede modificar ni borrar';
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_auditoria_inmutable
    BEFORE UPDATE OR DELETE ON auditoria
    FOR EACH ROW EXECUTE FUNCTION impedir_cambios_auditoria();

-- Permisos mínimos del servicio.
GRANT USAGE ON SCHEMA public TO reports_user;
GRANT SELECT, INSERT ON categorias TO reports_user;
GRANT USAGE ON SEQUENCE categorias_id_seq TO reports_user;
GRANT SELECT, INSERT, DELETE ON denuncias TO reports_user;
GRANT UPDATE (estado, gestor_asignado_id) ON denuncias TO reports_user;  -- el contenido no se puede editar
GRANT SELECT, INSERT ON mensajes TO reports_user;
GRANT USAGE ON SEQUENCE mensajes_id_seq TO reports_user;
GRANT SELECT, INSERT ON auditoria TO reports_user;                       -- sin UPDATE ni DELETE
GRANT USAGE ON SEQUENCE auditoria_id_seq TO reports_user;
