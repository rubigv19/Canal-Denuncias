import uuid
from datetime import date, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Estado = Literal["recibida", "en_investigacion", "resuelta", "archivada"]


class Entrada(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


# ---------------------------------------------------------------- público (informante)

class CategoriaSalida(BaseModel):
    id: int
    nombre: str


class RetoSalida(BaseModel):
    reto: str
    dificultad: int


class DenunciaNueva(Entrada):
    categoria_id: int = Field(gt=0)
    titulo: str = Field(min_length=5, max_length=150)
    descripcion: str = Field(min_length=20, max_length=5000)
    reto: str = Field(max_length=200)
    nonce: str = Field(max_length=32, pattern=r"^\d+$")


class AcuseSalida(BaseModel):
    codigo: str
    fecha_recepcion: date
    huella: str


class CodigoEntrada(Entrada):
    codigo: str = Field(min_length=20, max_length=40)


class MensajeInformante(Entrada):
    codigo: str = Field(min_length=20, max_length=40)
    texto: str = Field(min_length=1, max_length=2000)


class MensajeSalida(BaseModel):
    autor: str
    texto: str
    fecha: date


class SeguimientoSalida(BaseModel):
    categoria: str
    titulo: str
    descripcion: str
    estado: Estado
    fecha_recepcion: date
    huella: str
    mensajes: list[MensajeSalida]


# ---------------------------------------------------------------- gestores

class DenunciaResumen(BaseModel):
    id: uuid.UUID
    titulo: str
    estado: Estado
    fecha_recepcion: date


class DenunciaDetalle(DenunciaResumen):
    categoria: str
    descripcion: str
    huella: str
    mensajes: list[MensajeSalida]


class CambioEstado(Entrada):
    estado: Estado


class MensajeGestor(Entrada):
    texto: str = Field(min_length=1, max_length=2000)


# ---------------------------------------------------------------- administración

class CategoriaNueva(Entrada):
    nombre: str = Field(min_length=3, max_length=50)


class AuditoriaSalida(BaseModel):
    id: int
    usuario_id: uuid.UUID
    accion: str
    denuncia_id: uuid.UUID | None
    fecha: datetime
    hash: str


class VerificacionSalida(BaseModel):
    correcta: bool
    entradas: int
    primera_entrada_erronea: int | None


# ---------------------------------------------------------------- interno

class AuditoriaInterna(Entrada):
    usuario_id: uuid.UUID
    accion: str = Field(min_length=3, max_length=40)
    denuncia_id: uuid.UUID | None = None
