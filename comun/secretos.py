"""Lectura de secretos montados por Docker en /run/secrets.

Las claves y contraseñas nunca están en el código ni en variables de entorno:
cada servicio solo recibe los secretos que necesita (ver docker-compose.yml).
"""
import os
from functools import lru_cache
from pathlib import Path


@lru_cache(maxsize=None)
def leer_secreto(nombre: str) -> str:
    directorio = Path(os.environ.get("SECRETS_DIR", "/run/secrets"))
    ruta = directorio / nombre
    try:
        valor = ruta.read_text(encoding="utf-8").strip()
    except FileNotFoundError:
        raise RuntimeError(f"No se encuentra el secreto '{nombre}'") from None
    if not valor:
        raise RuntimeError(f"El secreto '{nombre}' está vacío")
    return valor
