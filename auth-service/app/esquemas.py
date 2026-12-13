"""Esquemas Pydantic de entrada y salida.

Los esquemas de entrada usan extra="forbid": cualquier campo que no esté declarado
(por ejemplo "rol" o "rol_id") provoca un error 422. Así se evita el mass assignment (E2).
"""
import uuid

from pydantic import BaseModel, ConfigDict, EmailStr, Field


class Entrada(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginEntrada(Entrada):
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    codigo_mfa: str | None = Field(default=None, pattern=r"^\d{6}$")


class TokenSalida(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expira_en: int
    rol: str
    mfa_activo: bool
    debe_configurar_mfa: bool


class CodigoMfaEntrada(Entrada):
    codigo: str = Field(pattern=r"^\d{6}$")


class MfaConfiguracionSalida(BaseModel):
    secreto: str
    uri: str


class UsuarioSalida(BaseModel):
    id: uuid.UUID
    email: str
    rol: str
    categoria_id: int | None
    mfa_activo: bool
    activo: bool
    bloqueado: bool


class GestorNuevo(Entrada):
    """Solo se pueden crear gestores desde la API; no existe campo de rol."""

    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    categoria_id: int = Field(gt=0)


class GestorCambios(Entrada):
    activo: bool | None = None
    categoria_id: int | None = Field(default=None, gt=0)
    desbloquear: bool = False
