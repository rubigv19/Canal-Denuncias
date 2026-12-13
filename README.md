# Canal de denuncias internas anónimas

Proyecto de Ingeniería III. Aplicación web segura basada en microservicios para que cualquier
empleado pueda informar de irregularidades de forma anónima (Ley 2/2023) y para que los gestores
autorizados tramiten las denuncias.

## Arquitectura

| Componente | Tecnología | Función |
| --- | --- | --- |
| `nginx` | Nginx (imagen sin privilegios) | Gateway: HTTPS, cabeceras de seguridad, rate limiting y frontend |
| `auth-service` | Python, FastAPI | Login, JWT, refresh tokens, MFA y gestión de gestores |
| `reports-service` | Python, FastAPI | Denuncias, seguimiento anónimo, mensajes y auditoría |
| `files-service` | Python, FastAPI | Adjuntos: validación, borrado de metadatos y cifrado |
| `db` | PostgreSQL 16 | Una base de datos y un usuario por microservicio |

Solo el gateway publica puertos (80 y 443). Los microservicios y la base de datos están en una red
interna de Docker sin salida al exterior.

```
canal-denuncias/
├── auth-service/        microservicio de autenticación
├── reports-service/     microservicio de denuncias
├── files-service/       microservicio de adjuntos
├── comun/               código compartido (secretos, cifrado AES-GCM, JWT, dependencias)
├── db/init/             scripts SQL de creación de bases de datos, usuarios, tablas y permisos
├── frontend/            interfaz web responsive (HTML, JavaScript y Bootstrap)
├── nginx/nginx.conf     configuración del gateway
├── scripts/             generación de secretos y certificado
├── tests/               pruebas unitarias
├── pruebas/             pruebas funcionales y de seguridad contra el sistema desplegado
└── docker-compose.yml
```

## Requisitos

- Docker Desktop (Windows o macOS) o Docker Engine con el plugin Compose (Linux).
- Python 3.10 o superior, solo para generar los secretos y ejecutar las pruebas.
- Los puertos 80 y 443 libres.

## Despliegue

### 1. Clonar el repositorio

```bash
git clone <url-del-repositorio-privado> canal-denuncias
cd canal-denuncias
```

### 2. Generar los secretos y el certificado TLS

```bash
python3 scripts/generar_secretos.py
```

En Windows se puede usar `python` en lugar de `python3`.

El script crea la carpeta `secrets/` con las contraseñas de la base de datos, la clave de firma de los
JWT, la clave AES-256 de cifrado de datos, el *pepper* de los códigos de seguimiento y el token interno
entre microservicios. También crea un certificado autofirmado para `localhost` en `certs/`. Si el equipo
no tiene OpenSSL, el certificado se genera con un contenedor temporal de Docker.

Las dos carpetas están en `.gitignore` y en `.dockerignore`: nunca se suben al repositorio ni entran en
las imágenes.

### 3. Construir y arrancar los contenedores

```bash
docker compose up -d --build
docker compose ps
```

La primera vez, PostgreSQL ejecuta `db/init/01_init.sh`, que crea las tres bases de datos, sus usuarios,
las tablas y los permisos. Cuando los cinco contenedores aparecen como `running` (y `db` como `healthy`),
la aplicación está disponible en **https://localhost**. El navegador avisará del certificado
autofirmado; en desarrollo se puede aceptar.

### 4. Crear el primer administrador

```bash
docker compose exec auth-service python -m app.crear_usuario --email admin@empresa.es --rol admin
```

La contraseña se pide por teclado (mínimo 12 caracteres). Por la API no se pueden crear administradores.

### 5. Activar MFA y crear gestores

1. Entrar en https://localhost/acceso.html con el administrador.
2. La primera vez la aplicación obliga a activar MFA: se pulsa **Generar clave**, se añade la clave en
   una aplicación de autenticación (Google Authenticator, Microsoft Authenticator, Aegis...) y se
   introduce el código de 6 cifras.
3. En el panel de administración se crean los gestores, cada uno asignado a una categoría.

También se pueden crear gestores desde la terminal:

```bash
docker compose exec auth-service python -m app.crear_usuario --email gestor@empresa.es --rol gestor --categoria 1
```

### 6. Uso

| Página | Quién | Para qué |
| --- | --- | --- |
| `https://localhost/` | Cualquiera | Portada con recomendaciones de anonimato |
| `/denunciar.html` | Informante, sin cuenta | Enviar una denuncia y obtener el código de seguimiento |
| `/seguimiento.html` | Informante, con su código | Ver el estado, hablar con el gestor y añadir adjuntos |
| `/acceso.html` | Gestores y administrador | Iniciar sesión |
| `/panel.html` | Gestor | Tramitar las denuncias de su categoría |
| `/admin.html` | Administrador | Gestores, categorías y verificación de la auditoría |

## Pruebas

### Pruebas unitarias

No necesitan Docker ni base de datos:

```bash
pip install -r tests/requirements.txt
python -m pytest tests -v
```

### Pruebas funcionales y de seguridad

Se ejecutan contra el sistema desplegado, a través del gateway. Hacen falta dos gestores de categorías
distintas:

```bash
docker compose exec auth-service python -m app.crear_usuario --email gestor.acoso@empresa.es --rol gestor --categoria 1
docker compose exec auth-service python -m app.crear_usuario --email gestor.fraude@empresa.es --rol gestor --categoria 2

pip install httpx pillow pyotp
python3 pruebas/pruebas_funcionales.py \
    --gestor1 gestor.acoso@empresa.es:CONTRASEÑA1 \
    --gestor2 gestor.fraude@empresa.es:CONTRASEÑA2 \
    --admin admin@empresa.es:CONTRASEÑA_ADMIN \
    --admin-mfa-secreto CLAVE_MFA_DEL_ADMIN
```

El script comprueba, entre otras cosas, la redirección a HTTPS, las cabeceras de seguridad, el envío y
seguimiento anónimo, el borrado de metadatos EXIF, el rechazo de ejecutables disfrazados, el 403 al
acceder a denuncias de otra categoría (IDOR), el rechazo de tokens manipulados o con `alg: none`, la
rotación de refresh tokens, el bloqueo tras cinco intentos fallidos, el rate limiting y la integridad de
la auditoría. Al final muestra cuántas pruebas se han superado. Como respeta el límite de cinco intentos
de login por minuto, tarda unos dos minutos.

### Comprobaciones manuales en la base de datos

```bash
# El servicio de denuncias no puede borrar la auditoría
docker compose exec db psql -U reports_user -d db_reports -c "DELETE FROM auditoria WHERE id = 1;"

# Ni siquiera el superusuario puede modificarla (trigger)
docker compose exec db psql -U postgres -d db_reports -c "UPDATE auditoria SET accion = 'x' WHERE id = 1;"

# El contenido de las denuncias está cifrado
docker compose exec db psql -U reports_user -d db_reports -c "SELECT titulo_cifrado FROM denuncias LIMIT 1;"

# Un servicio no puede conectarse a la base de datos de otro
docker compose exec db psql -U auth_user -d db_reports -c "SELECT * FROM denuncias;"
```

## Operación

```bash
docker compose logs -f nginx            # logs del gateway (sin IPs)
docker compose logs -f reports-service  # logs de un microservicio
docker compose down                     # parar, conservando los datos
docker compose down -v                  # parar y BORRAR todos los datos
```

Para desbloquear a un gestor que ha superado los intentos de login, el administrador pulsa
**Desbloquear** en su panel. Los bloqueos son temporales (de 5 a 60 minutos).

## Problemas habituales

| Síntoma | Solución |
| --- | --- |
| `secret file not found` al arrancar | Falta ejecutar `python3 scripts/generar_secretos.py` |
| El puerto 80 o 443 está ocupado | Cambiar `"80:8080"` y `"443:8443"` en `docker-compose.yml`, por ejemplo a `"8080:8080"` y `"8443:8443"` |
| Los servicios fallan al conectar con la base de datos tras cambiar los secretos | La base de datos ya se creó con las contraseñas antiguas: `docker compose down -v` y volver a arrancar |
| `429 Too Many Requests` | Es el rate limiting de Nginx; esperar un minuto |
