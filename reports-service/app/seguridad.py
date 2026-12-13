"""Códigos de seguimiento, prueba de trabajo anti-spam y auditoría encadenada."""
import base64
import hashlib
import hmac
import os
import secrets
import threading
import time
import uuid
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from comun.cifrado import hmac_sha256_hex, sha256_hex
from comun.secretos import leer_secreto

from .modelos import Auditoria

# ---------------------------------------------------------------- códigos de seguimiento (S3)


def generar_codigo() -> str:
    """128 bits aleatorios en base32, en grupos de 4 para que sea fácil de copiar."""
    bruto = base64.b32encode(secrets.token_bytes(16)).decode("ascii").rstrip("=")
    return "-".join(bruto[i:i + 4] for i in range(0, len(bruto), 4))


def normalizar_codigo(codigo: str) -> str:
    return codigo.replace("-", "").replace(" ", "").upper()


def hash_codigo(codigo: str) -> str:
    """El código nunca se guarda: solo su HMAC con una clave secreta (pepper)."""
    return hmac_sha256_hex(leer_secreto("codigo_pepper"), normalizar_codigo(codigo))


# ---------------------------------------------------------------- prueba de trabajo (D1, I7)
# Sustituye a un CAPTCHA externo: el navegador tiene que calcular hashes durante
# unos segundos antes de poder enviar una denuncia, sin enviar datos a terceros.

DIFICULTAD = int(os.environ.get("POW_DIFICULTAD", "16"))  # bits a cero al inicio del hash
VALIDEZ_RETO = 300  # segundos
_clave_retos = os.urandom(32)
_retos_usados: dict[str, float] = {}
_cerrojo = threading.Lock()


def _firma(datos: str) -> str:
    return hmac.new(_clave_retos, datos.encode(), hashlib.sha256).hexdigest()[:32]


def nuevo_reto() -> str:
    datos = f"{int(time.time())}.{secrets.token_hex(8)}"
    return f"{datos}.{_firma(datos)}"


def _bits_cero_iniciales(resumen: bytes) -> int:
    bits = 0
    for byte in resumen:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def verificar_reto(reto: str, nonce: str) -> bool:
    try:
        marca, aleatorio, firma = reto.split(".")
        emitido = int(marca)
    except ValueError:
        return False
    if not hmac.compare_digest(firma, _firma(f"{marca}.{aleatorio}")):
        return False
    ahora = time.time()
    if ahora - emitido > VALIDEZ_RETO:
        return False
    resumen = hashlib.sha256(f"{reto}:{nonce}".encode()).digest()
    if _bits_cero_iniciales(resumen) < DIFICULTAD:
        return False
    with _cerrojo:  # cada reto sirve una sola vez
        for usado, momento in list(_retos_usados.items()):
            if ahora - momento > VALIDEZ_RETO:
                del _retos_usados[usado]
        if reto in _retos_usados:
            return False
        _retos_usados[reto] = ahora
    return True


# ---------------------------------------------------------------- auditoría encadenada (T3, R1)

HASH_INICIAL = "0" * 64


def calcular_hash_auditoria(anterior: str, usuario_id, accion: str, denuncia_id, fecha: datetime) -> str:
    fecha_utc = fecha.astimezone(timezone.utc).isoformat()
    datos = "|".join([anterior, str(usuario_id), accion, str(denuncia_id or ""), fecha_utc])
    return sha256_hex(datos)


def registrar_auditoria(sesion: Session, usuario_id, accion: str, denuncia_id=None) -> None:
    """Añade una entrada enlazada con la anterior. No hace commit: va en la misma transacción."""
    # Bloqueo de transacción para que dos entradas simultáneas no compartan "anterior".
    sesion.execute(text("SELECT pg_advisory_xact_lock(4242)"))
    anterior = sesion.scalar(select(Auditoria.hash).order_by(Auditoria.id.desc()).limit(1)) or HASH_INICIAL
    fecha = datetime.now(timezone.utc).replace(microsecond=0)
    usuario_id = uuid.UUID(str(usuario_id))
    denuncia_id = uuid.UUID(str(denuncia_id)) if denuncia_id else None
    sesion.add(
        Auditoria(
            usuario_id=usuario_id,
            accion=accion,
            denuncia_id=denuncia_id,
            fecha=fecha,
            hash_anterior=anterior,
            hash=calcular_hash_auditoria(anterior, usuario_id, accion, denuncia_id, fecha),
        )
    )


def verificar_cadena(sesion: Session) -> tuple[bool, int, int | None]:
    anterior = HASH_INICIAL
    total = 0
    for entrada in sesion.scalars(select(Auditoria).order_by(Auditoria.id)):
        total += 1
        esperado = calcular_hash_auditoria(
            anterior, entrada.usuario_id, entrada.accion, entrada.denuncia_id, entrada.fecha
        )
        if entrada.hash_anterior != anterior or entrada.hash != esperado:
            return False, total, entrada.id
        anterior = entrada.hash
    return True, total, None
