"""Contraseñas, bloqueo por intentos, refresh tokens y MFA (amenazas S1, S2 y D3)."""
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

INTENTOS_ANTES_DE_BLOQUEO = 5
BLOQUEO_MAXIMO_MINUTOS = 60
DURACION_REFRESH = timedelta(days=7)

_hasher = PasswordHasher()  # Argon2id con los parámetros recomendados por la librería
# Hash ficticio para tardar lo mismo cuando el email no existe (evita enumerar usuarios).
_HASH_FICTICIO = _hasher.hash(secrets.token_urlsafe(16))


def hashear_password(password: str) -> str:
    return _hasher.hash(password)


def verificar_password(hash_guardado: str | None, password: str) -> bool:
    try:
        return _hasher.verify(hash_guardado or _HASH_FICTICIO, password) and hash_guardado is not None
    except (VerificationError, InvalidHashError):
        return False


def necesita_rehash(hash_guardado: str) -> bool:
    return _hasher.check_needs_rehash(hash_guardado)


def minutos_de_bloqueo(intentos: int) -> int:
    """Bloqueo progresivo y temporal: 5, 10, 20, 40 y como máximo 60 minutos."""
    if intentos < INTENTOS_ANTES_DE_BLOQUEO:
        return 0
    return min(5 * 2 ** (intentos - INTENTOS_ANTES_DE_BLOQUEO), BLOQUEO_MAXIMO_MINUTOS)


def ahora() -> datetime:
    return datetime.now(timezone.utc)


def nuevo_refresh_token() -> tuple[str, str, datetime]:
    """Devuelve (token para la cookie, hash para la base de datos, caducidad)."""
    token = secrets.token_urlsafe(32)
    return token, hash_refresh(token), ahora() + DURACION_REFRESH


def hash_refresh(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def nuevo_secreto_mfa() -> str:
    return pyotp.random_base32()


def uri_mfa(secreto: str, email: str) -> str:
    return pyotp.TOTP(secreto).provisioning_uri(name=email, issuer_name="Canal de denuncias")


def verificar_codigo_mfa(secreto: str, codigo: str) -> bool:
    return pyotp.TOTP(secreto).verify(codigo, valid_window=1)
