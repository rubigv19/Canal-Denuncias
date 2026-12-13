"""Dependencias de FastAPI para autenticación y autorización.

Cada microservicio vuelve a validar el token y el rol en cada petición,
aunque el gateway ya haya filtrado la petición (defensa en profundidad).
"""
import hmac
from dataclasses import dataclass

import jwt
from fastapi import Depends, Header, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .secretos import leer_secreto
from .tokens import verificar_access_token

_bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class UsuarioToken:
    id: str
    rol: str
    categoria_id: int | None
    mfa: bool


def _no_autenticado(detalle: str = "No autenticado") -> HTTPException:
    return HTTPException(status.HTTP_401_UNAUTHORIZED, detalle, headers={"WWW-Authenticate": "Bearer"})


def usuario_actual(cred: HTTPAuthorizationCredentials | None = Depends(_bearer)) -> UsuarioToken:
    if cred is None:
        raise _no_autenticado()
    try:
        datos = verificar_access_token(cred.credentials)
    except jwt.PyJWTError:
        raise _no_autenticado("Token no válido o caducado") from None
    return UsuarioToken(
        id=datos["sub"],
        rol=datos["rol"],
        categoria_id=datos.get("cat"),
        mfa=bool(datos.get("mfa")),
    )


def solo_gestor(usuario: UsuarioToken = Depends(usuario_actual)) -> UsuarioToken:
    if usuario.rol != "gestor" or usuario.categoria_id is None:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Acceso denegado")
    return usuario


def solo_admin(usuario: UsuarioToken = Depends(usuario_actual)) -> UsuarioToken:
    if usuario.rol != "admin":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Acceso denegado")
    if not usuario.mfa:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "El administrador debe activar MFA")
    return usuario


def token_interno(x_internal_token: str | None = Header(default=None)) -> None:
    """Protege los endpoints /internal, que solo se usan entre microservicios."""
    esperado = leer_secreto("internal_token")
    if not x_internal_token or not hmac.compare_digest(x_internal_token, esperado):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Acceso denegado")
