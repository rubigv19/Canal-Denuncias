"""files-service: subida, limpieza, cifrado y descarga de adjuntos."""
import logging
import os
import uuid
from pathlib import Path
from urllib.parse import quote

from fastapi import Depends, File, Form, HTTPException, Response, UploadFile, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from comun.app import crear_app
from comun.bd import crear_sesiones, dependencia_sesion
from comun.cifrado import cifrar, descifrar, descifrar_texto, sha256_hex
from comun.dependencias import UsuarioToken, solo_gestor, token_interno
from comun.internos import llamar, registrar_auditoria

from .ficheros import MAX_ADJUNTOS_POR_DENUNCIA, TAM_MAXIMO, FicheroNoValido, detectar_tipo, limpiar_metadatos, nombre_seguro
from .modelos import Adjunto

app = crear_app("files-service")
registro = logging.getLogger("files-service")
obtener_sesion = dependencia_sesion(crear_sesiones())
DIRECTORIO = Path(os.environ.get("FILES_DIR", "/data"))


class AdjuntoSalida(BaseModel):
    id: uuid.UUID
    nombre: str
    tipo_mime: str
    tamano_bytes: int


class CodigoEntrada(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    codigo: str = Field(min_length=20, max_length=40)


# ---------------------------------------------------------------- utilidades

def _ctx_nombre(adjunto_id) -> str:
    return f"adjuntos:nombre:{adjunto_id}"


def _ctx_fichero(adjunto_id) -> str:
    return f"adjuntos:fichero:{adjunto_id}"


def _salida(a: Adjunto) -> AdjuntoSalida:
    return AdjuntoSalida(
        id=a.id, nombre=descifrar_texto(a.nombre_cifrado, _ctx_nombre(a.id)), tipo_mime=a.tipo_mime, tamano_bytes=a.tamano_bytes
    )


def _denuncia_por_codigo(codigo: str) -> dict:
    respuesta = llamar("POST", "REPORTS_URL", "/internal/verificar-codigo", json={"codigo": codigo})
    if respuesta.status_code == 404:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Código de seguimiento no válido")
    respuesta.raise_for_status()
    return respuesta.json()


def _comprobar_categoria(denuncia_id: uuid.UUID, gestor: UsuarioToken) -> None:
    """El gestor solo puede ver adjuntos de denuncias de su categoría (E1)."""
    respuesta = llamar("GET", "REPORTS_URL", f"/internal/denuncias/{denuncia_id}/categoria")
    if respuesta.status_code == 404:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Denuncia no encontrada")
    respuesta.raise_for_status()
    if respuesta.json()["categoria_id"] != gestor.categoria_id:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No tiene permiso sobre esta denuncia")


def _leer_limitado(fichero: UploadFile) -> bytes:
    contenido = fichero.file.read(TAM_MAXIMO + 1)
    if len(contenido) > TAM_MAXIMO:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "El fichero supera los 10 MB")
    if not contenido:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "El fichero está vacío")
    return contenido


# ---------------------------------------------------------------- informante

@app.post("/api/files/informante", response_model=AdjuntoSalida, status_code=status.HTTP_201_CREATED)
def subir_adjunto(
    codigo: str = Form(min_length=20, max_length=40),
    fichero: UploadFile = File(),
    sesion: Session = Depends(obtener_sesion),
):
    denuncia = _denuncia_por_codigo(codigo)
    if not denuncia["abierta"]:
        raise HTTPException(status.HTTP_409_CONFLICT, "La denuncia está cerrada")
    denuncia_id = uuid.UUID(denuncia["denuncia_id"])

    existentes = sesion.scalar(select(func.count()).select_from(Adjunto).where(Adjunto.denuncia_id == denuncia_id))
    if existentes >= MAX_ADJUNTOS_POR_DENUNCIA:
        raise HTTPException(status.HTTP_409_CONFLICT, f"Máximo {MAX_ADJUNTOS_POR_DENUNCIA} adjuntos por denuncia")

    contenido = _leer_limitado(fichero)
    try:
        tipo = detectar_tipo(contenido)
        limpio = limpiar_metadatos(contenido, tipo)
    except FicheroNoValido as error:
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, str(error)) from None
    if len(limpio) > TAM_MAXIMO:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "El fichero supera los 10 MB")

    adjunto_id = uuid.uuid4()
    ruta = f"{adjunto_id.hex}.bin"  # nombre aleatorio: nunca se usa el nombre que envía el usuario
    (DIRECTORIO / ruta).write_bytes(cifrar(limpio, _ctx_fichero(adjunto_id)))
    adjunto = Adjunto(
        id=adjunto_id,
        denuncia_id=denuncia_id,
        nombre_cifrado=cifrar(nombre_seguro(fichero.filename, tipo), _ctx_nombre(adjunto_id)),
        tipo_mime=tipo,
        tamano_bytes=len(limpio),
        ruta_fichero=ruta,
        sha256=sha256_hex(limpio),
    )
    sesion.add(adjunto)
    sesion.commit()
    return _salida(adjunto)


@app.post("/api/files/informante/lista", response_model=list[AdjuntoSalida])
def adjuntos_informante(datos: CodigoEntrada, sesion: Session = Depends(obtener_sesion)):
    denuncia_id = uuid.UUID(_denuncia_por_codigo(datos.codigo)["denuncia_id"])
    return [_salida(a) for a in sesion.scalars(select(Adjunto).where(Adjunto.denuncia_id == denuncia_id))]


# ---------------------------------------------------------------- gestores

@app.get("/api/files/denuncia/{denuncia_id}", response_model=list[AdjuntoSalida])
def adjuntos_denuncia(denuncia_id: uuid.UUID, gestor: UsuarioToken = Depends(solo_gestor), sesion: Session = Depends(obtener_sesion)):
    _comprobar_categoria(denuncia_id, gestor)
    return [_salida(a) for a in sesion.scalars(select(Adjunto).where(Adjunto.denuncia_id == denuncia_id))]


@app.get("/api/files/{adjunto_id}/descarga")
def descargar(adjunto_id: uuid.UUID, gestor: UsuarioToken = Depends(solo_gestor), sesion: Session = Depends(obtener_sesion)):
    adjunto = sesion.get(Adjunto, adjunto_id)
    if adjunto is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Adjunto no encontrado")
    _comprobar_categoria(adjunto.denuncia_id, gestor)

    # Si la descarga no se puede auditar, no se entrega el fichero (R1).
    try:
        registrar_auditoria(gestor.id, "descargar_adjunto", str(adjunto.denuncia_id))
    except Exception:
        registro.exception("No se pudo auditar la descarga")
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Servicio no disponible") from None

    contenido = descifrar((DIRECTORIO / adjunto.ruta_fichero).read_bytes(), _ctx_fichero(adjunto.id))
    nombre = descifrar_texto(adjunto.nombre_cifrado, _ctx_nombre(adjunto.id))
    return Response(
        content=contenido,
        media_type=adjunto.tipo_mime,
        headers={
            # Siempre como descarga, nunca se abre dentro de la aplicación (T4).
            "Content-Disposition": f"attachment; filename=\"adjunto\"; filename*=UTF-8''{quote(nombre)}",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        },
    )


# ---------------------------------------------------------------- interno

@app.delete("/internal/adjuntos/denuncia/{denuncia_id}", dependencies=[Depends(token_interno)])
def borrar_de_denuncia(denuncia_id: uuid.UUID, sesion: Session = Depends(obtener_sesion)):
    adjuntos = sesion.scalars(select(Adjunto).where(Adjunto.denuncia_id == denuncia_id)).all()
    for adjunto in adjuntos:
        (DIRECTORIO / adjunto.ruta_fichero).unlink(missing_ok=True)
        sesion.delete(adjunto)
    sesion.commit()
    return {"borrados": len(adjuntos)}
