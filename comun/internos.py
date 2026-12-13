"""Llamadas entre microservicios por la red interna de Docker.

Van autenticadas con un token interno (cabecera X-Internal-Token) que el gateway
nunca reenvía, porque las rutas /internal no están publicadas en Nginx (amenaza S4).
"""
import os

import httpx

from .secretos import leer_secreto

TIEMPO_MAXIMO = 5.0


def _cabeceras() -> dict:
    return {"X-Internal-Token": leer_secreto("internal_token")}


def llamar(metodo: str, variable_url: str, ruta: str, **kwargs) -> httpx.Response:
    base = os.environ[variable_url].rstrip("/")
    return httpx.request(metodo, f"{base}{ruta}", headers=_cabeceras(), timeout=TIEMPO_MAXIMO, **kwargs)


def registrar_auditoria(usuario_id: str, accion: str, denuncia_id: str | None = None) -> None:
    """Añade una entrada al registro de auditoría central (reports-service)."""
    respuesta = llamar(
        "POST",
        "REPORTS_URL",
        "/internal/auditoria",
        json={"usuario_id": str(usuario_id), "accion": accion, "denuncia_id": denuncia_id},
    )
    respuesta.raise_for_status()
