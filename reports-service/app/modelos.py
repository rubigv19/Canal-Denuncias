import uuid
from datetime import date, datetime

from sqlalchemy import BigInteger, Date, DateTime, ForeignKey, LargeBinary, String
from sqlalchemy.dialects.postgresql import UUID
from sqlalchemy.orm import Mapped, mapped_column, relationship

from comun.bd import Base

ESTADOS = ("recibida", "en_investigacion", "resuelta", "archivada")


class Categoria(Base):
    __tablename__ = "categorias"

    id: Mapped[int] = mapped_column(primary_key=True)
    nombre: Mapped[str] = mapped_column(String(50), unique=True)


class Denuncia(Base):
    __tablename__ = "denuncias"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    codigo_hash: Mapped[str] = mapped_column(String(64), unique=True)
    categoria_id: Mapped[int] = mapped_column(ForeignKey("categorias.id"))
    titulo_cifrado: Mapped[bytes] = mapped_column(LargeBinary)
    descripcion_cifrada: Mapped[bytes] = mapped_column(LargeBinary)
    contenido_sha256: Mapped[str] = mapped_column(String(64))
    estado: Mapped[str] = mapped_column(String(20), default="recibida")
    fecha_recepcion: Mapped[date] = mapped_column(Date, default=date.today)
    gestor_asignado_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))

    categoria: Mapped[Categoria] = relationship(lazy="joined")
    mensajes: Mapped[list["Mensaje"]] = relationship(order_by="Mensaje.id", lazy="selectin")


class Mensaje(Base):
    __tablename__ = "mensajes"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    denuncia_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), ForeignKey("denuncias.id"))
    autor_tipo: Mapped[str] = mapped_column(String(10))
    gestor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    cuerpo_cifrado: Mapped[bytes] = mapped_column(LargeBinary)
    fecha: Mapped[date] = mapped_column(Date, default=date.today)


class Auditoria(Base):
    __tablename__ = "auditoria"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    usuario_id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True))
    accion: Mapped[str] = mapped_column(String(40))
    denuncia_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    fecha: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    hash_anterior: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64), unique=True)
