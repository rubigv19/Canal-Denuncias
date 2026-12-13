"""Creación de la aplicación FastAPI con la configuración segura común."""
import logging
import os

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")


def crear_app(nombre: str, lifespan=None) -> FastAPI:
    # Swagger solo en desarrollo (amenaza I6).
    depuracion = os.environ.get("DEBUG") == "1"
    app = FastAPI(
        title=nombre,
        docs_url="/docs" if depuracion else None,
        redoc_url=None,
        openapi_url="/openapi.json" if depuracion else None,
        lifespan=lifespan,
    )
    registro = logging.getLogger(nombre)

    @app.exception_handler(RequestValidationError)
    async def error_validacion(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Se indica qué campo falla, pero nunca se devuelve el valor recibido.
        errores = [
            {"campo": ".".join(str(p) for p in e.get("loc", [])[1:]), "error": e.get("msg", "")}
            for e in exc.errors()
        ]
        return JSONResponse(status_code=422, content={"detail": "Datos no válidos", "errores": errores})

    @app.exception_handler(Exception)
    async def error_generico(_: Request, exc: Exception) -> JSONResponse:
        # La traza solo va al log interno; el cliente recibe un mensaje genérico.
        registro.exception("Error no controlado: %s", type(exc).__name__)
        return JSONResponse(status_code=500, content={"detail": "Error interno"})

    @app.get("/salud", include_in_schema=False)
    def salud() -> dict:
        return {"estado": "ok"}

    return app
