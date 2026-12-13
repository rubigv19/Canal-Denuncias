"""Cifrado autenticado AES-256-GCM para los datos sensibles.

Cada valor cifrado se guarda como nonce (12 bytes) + texto cifrado + etiqueta.
El "contexto" se usa como dato asociado (AAD): liga el valor a su tabla, campo y fila,
de modo que un valor copiado a otra fila no se puede descifrar (amenaza T1).
"""
import base64
import hashlib
import hmac
import os
from functools import lru_cache

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .secretos import leer_secreto

TAM_NONCE = 12


@lru_cache(maxsize=1)
def _aes() -> AESGCM:
    clave = base64.b64decode(leer_secreto("data_key"))
    if len(clave) != 32:
        raise RuntimeError("La clave de datos debe tener 32 bytes (AES-256)")
    return AESGCM(clave)


def cifrar(datos: bytes | str, contexto: str) -> bytes:
    if isinstance(datos, str):
        datos = datos.encode("utf-8")
    nonce = os.urandom(TAM_NONCE)
    return nonce + _aes().encrypt(nonce, datos, contexto.encode("utf-8"))


def descifrar(blob: bytes, contexto: str) -> bytes:
    blob = bytes(blob)
    return _aes().decrypt(blob[:TAM_NONCE], blob[TAM_NONCE:], contexto.encode("utf-8"))


def descifrar_texto(blob: bytes, contexto: str) -> str:
    return descifrar(blob, contexto).decode("utf-8")


def sha256_hex(datos: bytes | str) -> str:
    if isinstance(datos, str):
        datos = datos.encode("utf-8")
    return hashlib.sha256(datos).hexdigest()


def hmac_sha256_hex(clave: str, datos: str) -> str:
    return hmac.new(clave.encode("utf-8"), datos.encode("utf-8"), hashlib.sha256).hexdigest()
