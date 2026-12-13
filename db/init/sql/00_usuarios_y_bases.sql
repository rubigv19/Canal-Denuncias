-- Un usuario de base de datos por microservicio (principio de mínimo privilegio).
-- Las contraseñas llegan como variables de psql desde 01_init.sh.
CREATE ROLE auth_user LOGIN PASSWORD :'auth_pw';
CREATE ROLE reports_user LOGIN PASSWORD :'reports_pw';
CREATE ROLE files_user LOGIN PASSWORD :'files_pw';

CREATE DATABASE db_auth;
CREATE DATABASE db_reports;
CREATE DATABASE db_files;

-- Nadie puede conectarse a una base de datos salvo su servicio.
REVOKE ALL ON DATABASE db_auth FROM PUBLIC;
REVOKE ALL ON DATABASE db_reports FROM PUBLIC;
REVOKE ALL ON DATABASE db_files FROM PUBLIC;

GRANT CONNECT ON DATABASE db_auth TO auth_user;
GRANT CONNECT ON DATABASE db_reports TO reports_user;
GRANT CONNECT ON DATABASE db_files TO files_user;
