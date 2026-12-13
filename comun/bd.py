"""Conexión a PostgreSQL con el usuario propio de cada servicio."""
import os
from collections.abc import Iterator

from sqlalchemy import URL, create_engine
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from .secretos import leer_secreto


class Base(DeclarativeBase):
    pass


def crear_sesiones() -> sessionmaker:
    url = URL.create(
        "postgresql+psycopg",
        username=os.environ["DB_USER"],
        password=leer_secreto(os.environ["DB_PASSWORD_SECRET"]),
        host=os.environ.get("DB_HOST", "db"),
        port=int(os.environ.get("DB_PORT", "5432")),
        database=os.environ["DB_NAME"],
    )
    motor = create_engine(url, pool_pre_ping=True, pool_size=5, max_overflow=5)
    return sessionmaker(bind=motor, expire_on_commit=False)


def dependencia_sesion(sesiones: sessionmaker):
    def obtener_sesion() -> Iterator[Session]:
        with sesiones() as sesion:
            yield sesion

    return obtener_sesion
