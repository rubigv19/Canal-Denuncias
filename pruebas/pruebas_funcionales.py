#!/usr/bin/env python3
"""Pruebas funcionales y de seguridad contra el sistema desplegado (a través del gateway).

Requisitos:  pip install httpx pillow pyotp
Uso:
    python3 pruebas/pruebas_funcionales.py \
        --gestor1 gestor.acoso@empresa.es:ContraseñaGestor1 \
        --gestor2 gestor.fraude@empresa.es:ContraseñaGestor2 \
        --admin admin@empresa.es:ContraseñaAdmin

gestor1 y gestor2 deben ser de categorías distintas. Las pruebas de login respetan
el límite de Nginx (5 intentos por minuto), así que tardan alrededor de dos minutos.
Al terminar se muestra un resumen con cada prueba superada o fallida.
"""
import argparse
import base64
import hashlib
import io
import json
import sys
import time
import warnings

import httpx

warnings.filterwarnings("ignore")  # certificado autofirmado de desarrollo

VERDE, ROJO, GRIS, FIN = "\033[32m", "\033[31m", "\033[90m", "\033[0m"
resultados: list[tuple[str, str, bool, str]] = []


def comprobar(codigo: str, descripcion: str, condicion: bool, detalle: str = "") -> bool:
    resultados.append((codigo, descripcion, condicion, detalle))
    marca = f"{VERDE}OK   {FIN}" if condicion else f"{ROJO}FALLO{FIN}"
    print(f"  [{marca}] {codigo:<5} {descripcion}" + (f" {GRIS}({detalle}){FIN}" if detalle else ""))
    return condicion


def titulo(texto: str) -> None:
    print(f"\n== {texto}")


def cliente(url: str) -> httpx.Client:
    return httpx.Client(base_url=url, verify=False, timeout=30, follow_redirects=False)


def con_limite(peticion):
    """Repite la petición si Nginx responde 429 (límite de intentos de login)."""
    for _ in range(8):
        respuesta = peticion()
        if respuesta.status_code != 429:
            return respuesta
        time.sleep(13)
    return respuesta


def login(c: httpx.Client, credenciales: str, codigo_mfa: str | None = None) -> httpx.Response:
    email, password = credenciales.split(":", 1)
    cuerpo = {"email": email, "password": password}
    if codigo_mfa:
        cuerpo["codigo_mfa"] = codigo_mfa
    return con_limite(lambda: c.post("/api/auth/login", json=cuerpo))


def resolver_reto(c: httpx.Client) -> tuple[str, str]:
    datos = c.get("/api/reports/reto").json()
    reto, dificultad = datos["reto"], datos["dificultad"]
    nonce = 0
    while True:
        resumen = hashlib.sha256(f"{reto}:{nonce}".encode()).digest()
        bits = 0
        for byte in resumen:
            if byte == 0:
                bits += 8
                continue
            bits += 8 - byte.bit_length()
            break
        if bits >= dificultad:
            return reto, str(nonce)
        nonce += 1


def imagen_con_metadatos() -> bytes:
    from PIL import Image

    imagen = Image.new("RGB", (64, 64), (200, 30, 30))
    exif = Image.Exif()
    exif[0x013B] = "Nombre Del Informante"    # Artist
    exif[0x0110] = "Movil personal modelo X"  # Model
    salida = io.BytesIO()
    imagen.save(salida, "JPEG", exif=exif.tobytes())
    return salida.getvalue()


def token_manipulado(token: str) -> str:
    cabecera, cuerpo, firma = token.split(".")
    datos = json.loads(base64.urlsafe_b64decode(cuerpo + "=="))
    datos["rol"], datos["cat"] = "admin", None
    nuevo = base64.urlsafe_b64encode(json.dumps(datos).encode()).decode().rstrip("=")
    return f"{cabecera}.{nuevo}.{firma}"


def token_sin_firma(token: str) -> str:
    _, cuerpo, _ = token.split(".")
    cabecera = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode().rstrip("=")
    return f"{cabecera}.{cuerpo}."


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--url", default="https://localhost")
    p.add_argument("--url-http", default="http://localhost", help="dirección HTTP del gateway (para probar la redirección)")
    p.add_argument("--gestor1", required=True, help="email:contraseña de un gestor")
    p.add_argument("--gestor2", required=True, help="email:contraseña de un gestor de OTRA categoría")
    p.add_argument("--admin", help="email:contraseña del administrador")
    p.add_argument("--admin-mfa-secreto", help="clave TOTP del administrador si ya tiene MFA activado")
    args = p.parse_args()

    publico = cliente(args.url)

    # ------------------------------------------------------------------ gateway
    titulo("Gateway y cabeceras de seguridad")
    r = httpx.get(args.url_http, follow_redirects=False, verify=False)
    comprobar("P01", "HTTP redirige a HTTPS", r.status_code == 301 and r.headers.get("location", "").startswith("https://"), str(r.status_code))
    r = publico.get("/")
    cabeceras = ["strict-transport-security", "content-security-policy", "x-content-type-options", "x-frame-options", "referrer-policy"]
    faltan = [h for h in cabeceras if h not in r.headers]
    comprobar("P02", "Cabeceras HSTS, CSP, nosniff, X-Frame-Options y Referrer-Policy", not faltan, "faltan: " + ", ".join(faltan) if faltan else "")
    r = publico.get("/docs")
    comprobar("P03", "Swagger y rutas internas no publicadas", r.status_code == 404 and publico.post("/internal/auditoria").status_code == 404)

    # ------------------------------------------------------------------ informante
    titulo("Informante anónimo")
    gestor1 = cliente(args.url)
    r = login(gestor1, args.gestor1)
    if not comprobar("P04", "Login de gestor 1", r.status_code == 200, str(r.status_code)):
        return resumen()
    token1 = r.json()["access_token"]
    cat1 = json.loads(base64.urlsafe_b64decode(token1.split(".")[1] + "=="))["cat"]

    reto, nonce = resolver_reto(publico)
    denuncia = {
        "categoria_id": cat1,
        "titulo": "Prueba funcional " + time.strftime("%d/%m %H:%M:%S"),
        "descripcion": "Descripción de prueba generada por el script de pruebas funcionales.",
        "reto": reto,
        "nonce": nonce,
    }
    r = publico.post("/api/reports/denuncias", json=denuncia)
    ok = comprobar("P05", "Envío de denuncia anónima con prueba de trabajo", r.status_code == 201, str(r.status_code))
    if not ok:
        return resumen()
    acuse = r.json()
    codigo = acuse["codigo"]
    huella = hashlib.sha256(f"{denuncia['titulo']}\n{denuncia['descripcion']}".encode()).hexdigest()
    comprobar("P06", "El acuse incluye código de 128 bits y huella SHA-256 correcta", len(codigo.replace("-", "")) == 26 and acuse["huella"] == huella)

    r = publico.post("/api/reports/denuncias", json=denuncia)
    comprobar("P07", "Un reto anti-spam reutilizado se rechaza", r.status_code == 400, str(r.status_code))

    r = publico.post("/api/reports/seguimiento", json={"codigo": codigo})
    comprobar("P08", "Consulta con el código de seguimiento", r.status_code == 200 and r.json()["estado"] == "recibida", str(r.status_code))
    r = publico.post("/api/reports/seguimiento", json={"codigo": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GG"})
    comprobar("P09", "Un código inventado no da acceso", r.status_code == 404, str(r.status_code))

    r = publico.post("/api/reports/seguimiento/mensajes", json={"codigo": codigo, "texto": "Mensaje del informante"})
    comprobar("P10", "El informante envía un mensaje al gestor", r.status_code == 201, str(r.status_code))

    jpg = imagen_con_metadatos()
    r = publico.post("/api/files/informante", data={"codigo": codigo}, files={"fichero": ("foto_movil.jpg", jpg, "image/jpeg")})
    comprobar("P11", "Subida de imagen JPG", r.status_code == 201, str(r.status_code))
    adjunto_id = r.json()["id"] if r.status_code == 201 else None

    ejecutable = b"MZ\x90\x00" + b"\x00" * 200
    r = publico.post("/api/files/informante", data={"codigo": codigo}, files={"fichero": ("factura.jpg", ejecutable, "image/jpeg")})
    comprobar("P12", "Un ejecutable renombrado a .jpg se rechaza", r.status_code == 415, str(r.status_code))

    # ------------------------------------------------------------------ gestor
    titulo("Gestor y control de acceso")
    cab1 = {"Authorization": f"Bearer {token1}"}
    r = gestor1.get("/api/reports/denuncias", headers=cab1)
    denuncia_id = next((d["id"] for d in r.json() if d["titulo"] == denuncia["titulo"]), None) if r.status_code == 200 else None
    comprobar("P13", "El gestor ve las denuncias de su categoría", denuncia_id is not None, str(r.status_code))

    r = gestor1.get(f"/api/reports/denuncias/{denuncia_id}", headers=cab1)
    comprobar("P14", "El gestor abre la denuncia descifrada", r.status_code == 200 and r.json()["descripcion"] == denuncia["descripcion"], str(r.status_code))
    r = gestor1.patch(f"/api/reports/denuncias/{denuncia_id}", headers=cab1, json={"estado": "en_investigacion"})
    comprobar("P15", "El gestor cambia el estado", r.status_code == 200 and r.json()["estado"] == "en_investigacion", str(r.status_code))
    r = gestor1.post(f"/api/reports/denuncias/{denuncia_id}/mensajes", headers=cab1, json={"texto": "Respuesta del gestor"})
    comprobar("P16", "El gestor responde al informante", r.status_code == 201, str(r.status_code))
    r = publico.post("/api/reports/seguimiento", json={"codigo": codigo})
    seguimiento = r.json() if r.status_code == 200 else {"estado": "", "mensajes": []}
    comprobar(
        "P17",
        "El informante ve el nuevo estado y la respuesta",
        seguimiento["estado"] == "en_investigacion" and bool(seguimiento["mensajes"]) and seguimiento["mensajes"][-1]["autor"] == "gestor",
    )

    if adjunto_id:
        r = gestor1.get(f"/api/files/{adjunto_id}/descarga", headers=cab1)
        sin_exif = r.status_code == 200 and b"Nombre Del Informante" not in r.content and b"Exif" not in r.content
        comprobar("P18", "El adjunto descargado no conserva los metadatos EXIF", sin_exif, r.headers.get("content-disposition", "")[:30])

    gestor2 = cliente(args.url)
    r = login(gestor2, args.gestor2)
    if comprobar("P19", "Login de gestor 2 (otra categoría)", r.status_code == 200, str(r.status_code)):
        cab2 = {"Authorization": f"Bearer {r.json()['access_token']}"}
        r = gestor2.get(f"/api/reports/denuncias/{denuncia_id}", headers=cab2)
        comprobar("P20", "IDOR: un gestor de otra categoría recibe 403", r.status_code == 403, str(r.status_code))
        if adjunto_id:
            r = gestor2.get(f"/api/files/{adjunto_id}/descarga", headers=cab2)
            comprobar("P21", "IDOR: tampoco puede descargar sus adjuntos", r.status_code == 403, str(r.status_code))

    # ------------------------------------------------------------------ tokens
    titulo("Autenticación y tokens")
    r = publico.get("/api/reports/denuncias")
    comprobar("P22", "Sin token: 401", r.status_code == 401, str(r.status_code))
    r = publico.get("/api/reports/denuncias", headers={"Authorization": f"Bearer {token_manipulado(token1)}"})
    comprobar("P23", "Token con el rol cambiado a admin: 401", r.status_code == 401, str(r.status_code))
    r = publico.get("/api/reports/denuncias", headers={"Authorization": f"Bearer {token_sin_firma(token1)}"})
    comprobar("P24", "Token con algoritmo 'none': 401", r.status_code == 401, str(r.status_code))
    r = con_limite(lambda: publico.post("/api/auth/login", json={"email": "x@x.es", "password": "x", "rol": "admin"}))
    comprobar("P25", "Campos no permitidos (mass assignment) se rechazan: 422", r.status_code == 422, str(r.status_code))
    r = gestor1.post("/api/auth/usuarios", headers=cab1, json={"email": "nuevo@empresa.es", "password": "x" * 12, "categoria_id": 1})
    comprobar("P26", "Un gestor no puede crear usuarios: 403", r.status_code == 403, str(r.status_code))

    cookie_vieja = gestor1.cookies.get("refresh_token")
    r = gestor1.post("/api/auth/refresh")
    comprobar("P27", "Renovación de sesión con el refresh token (rotación)", r.status_code == 200 and gestor1.cookies.get("refresh_token") != cookie_vieja, str(r.status_code))
    atacante = cliente(args.url)
    atacante.cookies.set("refresh_token", cookie_vieja, path="/api/auth")
    r = atacante.post("/api/auth/refresh")
    r2 = gestor1.post("/api/auth/refresh")
    comprobar("P28", "Reutilizar un refresh token antiguo cierra todas las sesiones", r.status_code == 401 and r2.status_code == 401, f"{r.status_code}/{r2.status_code}")

    # ------------------------------------------------------------------ administrador
    if args.admin:
        titulo("Administrador")
        admin = cliente(args.url)
        codigo_mfa = None
        if args.admin_mfa_secreto:
            import pyotp

            codigo_mfa = pyotp.TOTP(args.admin_mfa_secreto).now()
        r = login(admin, args.admin, codigo_mfa)
        comprobar("P29", "Login del administrador", r.status_code == 200, str(r.status_code))
        if r.status_code == 200:
            sesion = r.json()
            cab_a = {"Authorization": f"Bearer {sesion['access_token']}"}
            if sesion["debe_configurar_mfa"]:
                r = admin.get("/api/auth/usuarios", headers=cab_a)
                comprobar("P30", "Sin MFA activado el administrador no puede operar: 403", r.status_code == 403, str(r.status_code))
                import pyotp

                secreto = admin.post("/api/auth/mfa/configurar", headers=cab_a).json()["secreto"]
                r = admin.post("/api/auth/mfa/activar", headers=cab_a, json={"codigo": pyotp.TOTP(secreto).now()})
                comprobar("P31", "Activación de MFA (TOTP)", r.status_code == 200, f"guarde esta clave para la próxima vez: {secreto}")
                cab_a = {"Authorization": f"Bearer {r.json()['access_token']}"}
            r = admin.get(f"/api/reports/denuncias/{denuncia_id}", headers=cab_a)
            comprobar("P32", "El administrador no puede leer denuncias: 403", r.status_code == 403, str(r.status_code))
            r = admin.get("/api/reports/auditoria?limite=20", headers=cab_a)
            acciones = [e["accion"] for e in r.json()] if r.status_code == 200 else []
            comprobar("P33", "La auditoría registra consultas, cambios y descargas", {"consultar_denuncia", "descargar_adjunto"} <= set(acciones), ", ".join(acciones[:5]))
            r = admin.get("/api/reports/auditoria/verificar", headers=cab_a)
            comprobar("P34", "La cadena de hashes de la auditoría está íntegra", r.status_code == 200 and r.json()["correcta"], json.dumps(r.json()) if r.status_code == 200 else str(r.status_code))

    # ------------------------------------------------------------------ fuerza bruta y rate limiting
    titulo("Fuerza bruta y límites")
    email2 = args.gestor2.split(":", 1)[0]
    for _ in range(5):
        login(cliente(args.url), f"{email2}:contraseña-incorrecta")
    r = login(cliente(args.url), args.gestor2)
    comprobar("P35", "Tras 5 intentos fallidos la cuenta se bloquea (aunque la contraseña sea correcta)", r.status_code == 401, str(r.status_code))
    codigos = [publico.post("/api/reports/seguimiento", json={"codigo": "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GG"}).status_code for _ in range(12)]
    comprobar("P36", "Rate limiting en la consulta por código (429)", 429 in codigos, f"{codigos.count(429)} de 12 bloqueadas")

    return resumen()


def resumen() -> int:
    total = len(resultados)
    fallos = [r for r in resultados if not r[2]]
    print(f"\nResultado: {total - len(fallos)} de {total} pruebas superadas")
    if fallos:
        print("Fallidas: " + ", ".join(r[0] for r in fallos))
    print("Nota: la cuenta de gestor 2 queda bloqueada temporalmente; el administrador puede desbloquearla.")
    return 1 if fallos else 0


if __name__ == "__main__":
    sys.exit(main())
