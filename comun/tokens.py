"""Emisión y validación de los JWT de acceso (amenaza S2).

- Algoritmo fijado en el servidor (HS256): se rechaza "none" y cualquier otro.
- Se validan siempre exp, iat, iss y aud.
- Vida corta: 15 minutos. La sesión se mantiene con un refresh token rotatorio.
"""
import time
import uuid

import jwt

from .secretos import leer_secreto

EMISOR = "auth-service"
AUDIENCIA = "canal-denuncias"
ALGORITMO = "HS256"
DURACION_ACCESS = 15 * 60  # segundos


def crear_access_token(usuario_id: str, rol: str, categoria_id: int | None, mfa: bool) -> str:
    ahora = int(time.time())
    datos = {
        "sub": str(usuario_id),
        "rol": rol,
        "cat": categoria_id,
        "mfa": mfa,
        "tipo": "access",
        "iss": EMISOR,
        "aud": AUDIENCIA,
        "iat": ahora,
        "exp": ahora + DURACION_ACCESS,
        "jti": uuid.uuid4().hex,
    }
    return jwt.encode(datos, leer_secreto("jwt_secret"), algorithm=ALGORITMO)


def verificar_access_token(token: str) -> dict:
    datos = jwt.decode(
        token,
        leer_secreto("jwt_secret"),
        algorithms=[ALGORITMO],
        audience=AUDIENCIA,
        issuer=EMISOR,
        options={"require": ["exp", "iat", "sub", "aud", "iss"]},
    )
    if datos.get("tipo") != "access" or datos.get("rol") not in ("admin", "gestor"):
        raise jwt.InvalidTokenError("Token de tipo incorrecto")
    return datos
