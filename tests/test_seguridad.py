"""Pruebas unitarias de las piezas de seguridad (no necesitan base de datos ni Docker).

Ejecutar desde la raíz del repositorio:
    pip install -r tests/requirements.txt
    python -m pytest tests -v
"""
import base64
import io
import json
import os
import sys
import time
from pathlib import Path

import jwt
import pytest

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
sys.path.insert(0, str(RAIZ / "reports-service"))


@pytest.fixture(autouse=True, scope="session")
def secretos(tmp_path_factory):
    directorio = tmp_path_factory.mktemp("secretos")
    (directorio / "data_key").write_text(base64.b64encode(os.urandom(32)).decode())
    (directorio / "jwt_secret").write_text("clave-de-pruebas-" + "x" * 48)
    (directorio / "codigo_pepper").write_text("pepper-de-pruebas")
    os.environ["SECRETS_DIR"] = str(directorio)
    from comun.secretos import leer_secreto

    leer_secreto.cache_clear()
    yield


# ---------------------------------------------------------------- cifrado (T1, I3)

def test_cifrado_ida_y_vuelta():
    from comun.cifrado import cifrar, descifrar_texto

    blob = cifrar("texto confidencial", "denuncias:titulo:1")
    assert b"confidencial" not in blob
    assert descifrar_texto(blob, "denuncias:titulo:1") == "texto confidencial"


def test_cifrado_detecta_manipulacion():
    from cryptography.exceptions import InvalidTag

    from comun.cifrado import cifrar, descifrar

    blob = bytearray(cifrar("texto", "ctx"))
    blob[-1] ^= 0x01
    with pytest.raises(InvalidTag):
        descifrar(bytes(blob), "ctx")


def test_cifrado_ligado_a_su_fila():
    from cryptography.exceptions import InvalidTag

    from comun.cifrado import cifrar, descifrar

    blob = cifrar("texto", "denuncias:titulo:fila-1")
    with pytest.raises(InvalidTag):
        descifrar(blob, "denuncias:titulo:fila-2")


# ---------------------------------------------------------------- JWT (S2)

def test_token_valido():
    from comun.tokens import crear_access_token, verificar_access_token

    datos = verificar_access_token(crear_access_token("u1", "gestor", 3, False))
    assert datos["sub"] == "u1" and datos["rol"] == "gestor" and datos["cat"] == 3


def test_token_caducado():
    from comun.secretos import leer_secreto
    from comun.tokens import verificar_access_token

    pasado = int(time.time()) - 3600
    token = jwt.encode(
        {"sub": "u1", "rol": "gestor", "tipo": "access", "iss": "auth-service", "aud": "canal-denuncias", "iat": pasado, "exp": pasado + 60},
        leer_secreto("jwt_secret"),
        algorithm="HS256",
    )
    with pytest.raises(jwt.ExpiredSignatureError):
        verificar_access_token(token)


def test_token_manipulado():
    from comun.tokens import crear_access_token, verificar_access_token

    cabecera, cuerpo, firma = crear_access_token("u1", "gestor", 3, False).split(".")
    datos = json.loads(base64.urlsafe_b64decode(cuerpo + "=="))
    datos["rol"] = "admin"
    cuerpo = base64.urlsafe_b64encode(json.dumps(datos).encode()).decode().rstrip("=")
    with pytest.raises(jwt.InvalidSignatureError):
        verificar_access_token(f"{cabecera}.{cuerpo}.{firma}")


def test_token_alg_none():
    from comun.tokens import verificar_access_token

    token = jwt.encode({"sub": "u1", "rol": "admin"}, key=None, algorithm="none")
    with pytest.raises(jwt.InvalidTokenError):
        verificar_access_token(token)


def test_token_otra_clave():
    from comun.tokens import verificar_access_token

    ahora = int(time.time())
    token = jwt.encode(
        {"sub": "u1", "rol": "admin", "tipo": "access", "iss": "auth-service", "aud": "canal-denuncias", "iat": ahora, "exp": ahora + 60},
        "clave-del-atacante-" + "y" * 40,
        algorithm="HS256",
    )
    with pytest.raises(jwt.InvalidSignatureError):
        verificar_access_token(token)


# ---------------------------------------------------------------- códigos y prueba de trabajo (S3, D1)

def test_codigo_seguimiento():
    from app.seguridad import generar_codigo, hash_codigo

    codigos = {generar_codigo() for _ in range(1000)}
    assert len(codigos) == 1000  # sin repeticiones
    codigo = codigos.pop()
    assert len(codigo.replace("-", "")) == 26  # 128 bits en base32
    assert hash_codigo(codigo) == hash_codigo(codigo.lower().replace("-", " "))
    assert codigo not in hash_codigo(codigo)


def test_reto_valido_y_de_un_solo_uso():
    import hashlib

    from app import seguridad

    reto = seguridad.nuevo_reto()
    nonce = 0
    while seguridad._bits_cero_iniciales(hashlib.sha256(f"{reto}:{nonce}".encode()).digest()) < seguridad.DIFICULTAD:
        nonce += 1
    assert seguridad.verificar_reto(reto, str(nonce))
    assert not seguridad.verificar_reto(reto, str(nonce))  # reutilizado


def test_reto_falsificado():
    from app import seguridad

    assert not seguridad.verificar_reto("1700000000.abcdef.firmafalsa", "0")


# ---------------------------------------------------------------- auditoría encadenada (T3)

def test_hash_auditoria_detecta_cambios():
    from datetime import datetime, timezone

    from app.seguridad import HASH_INICIAL, calcular_hash_auditoria

    fecha = datetime(2026, 12, 1, 10, 0, tzinfo=timezone.utc)
    original = calcular_hash_auditoria(HASH_INICIAL, "u1", "consultar_denuncia", "d1", fecha)
    assert original != calcular_hash_auditoria(HASH_INICIAL, "u1", "estado:archivada", "d1", fecha)
    assert original != calcular_hash_auditoria(HASH_INICIAL, "u2", "consultar_denuncia", "d1", fecha)


# ---------------------------------------------------------------- adjuntos (T4, I2)

def test_rechaza_ejecutable_disfrazado():
    ficheros = _cargar_ficheros()
    with pytest.raises(ficheros.FicheroNoValido):
        ficheros.detectar_tipo(b"MZ\x90\x00" + b"\x00" * 100)


def test_elimina_exif():
    from PIL import Image

    ficheros = _cargar_ficheros()
    imagen = Image.new("RGB", (32, 32), "red")
    exif = Image.Exif()
    exif[0x013B] = "Nombre Del Informante"
    buffer = io.BytesIO()
    imagen.save(buffer, "JPEG", exif=exif.tobytes())
    limpio = ficheros.limpiar_metadatos(buffer.getvalue(), "image/jpeg")
    assert b"Nombre Del Informante" not in limpio
    assert not Image.open(io.BytesIO(limpio)).getexif()


def test_nombre_seguro():
    ficheros = _cargar_ficheros()
    assert ficheros.nombre_seguro("../../etc/passwd.pdf", "application/pdf") == "passwd.pdf"
    assert ficheros.nombre_seguro("foto.exe", "image/png") == "foto.png"


def _cargar_ficheros():
    import importlib.util

    spec = importlib.util.spec_from_file_location("ficheros_files", RAIZ / "files-service" / "app" / "ficheros.py")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo
