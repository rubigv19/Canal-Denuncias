"""reports-service: denuncias, seguimiento anónimo, mensajes y auditoría."""
import asyncio
import logging
import uuid
from contextlib import asynccontextmanager
from datetime import date, timedelta

from fastapi import Depends, FastAPI, HTTPException, Query, status
from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from comun.app import crear_app
from comun.bd import crear_sesiones, dependencia_sesion
from comun.cifrado import cifrar, descifrar_texto, sha256_hex
from comun.dependencias import UsuarioToken, solo_admin, solo_gestor, token_interno
from comun.internos import llamar

from . import seguridad as seg
from .esquemas import (
    AcuseSalida,
    AuditoriaInterna,
    AuditoriaSalida,
    CambioEstado,
    CategoriaNueva,
    CategoriaSalida,
    CodigoEntrada,
    DenunciaDetalle,
    DenunciaNueva,
    DenunciaResumen,
    MensajeGestor,
    MensajeInformante,
    MensajeSalida,
    RetoSalida,
    SeguimientoSalida,
    VerificacionSalida,
)
from .modelos import Auditoria, Categoria, Denuncia, Mensaje

registro = logging.getLogger("reports-service")
sesiones = crear_sesiones()
obtener_sesion = dependencia_sesion(sesiones)

DIAS_CONSERVACION_SIN_INVESTIGAR = 90  # Ley 2/2023: supresión a los tres meses (RS-11)
CODIGO_NO_VALIDO = "Código de seguimiento no válido"


# ---------------------------------------------------------------- supresión periódica

def suprimir_denuncias_caducadas() -> int:
    limite = date.today() - timedelta(days=DIAS_CONSERVACION_SIN_INVESTIGAR)
    with sesiones() as sesion:
        ids = sesion.scalars(
            select(Denuncia.id).where(Denuncia.estado == "recibida", Denuncia.fecha_recepcion < limite)
        ).all()
        for denuncia_id in ids:
            try:
                llamar("DELETE", "FILES_URL", f"/internal/adjuntos/denuncia/{denuncia_id}").raise_for_status()
            except Exception:
                registro.exception("No se pudieron borrar los adjuntos; se reintentará más tarde")
                continue
            sesion.execute(delete(Denuncia).where(Denuncia.id == denuncia_id))
        sesion.commit()
    return len(ids)


@asynccontextmanager
async def ciclo_de_vida(_: FastAPI):
    async def tarea():
        while True:
            try:
                borradas = await asyncio.to_thread(suprimir_denuncias_caducadas)
                if borradas:
                    registro.info("Suprimidas %s denuncias sin investigación iniciada", borradas)
            except Exception:
                registro.exception("Fallo en la supresión periódica")
            await asyncio.sleep(12 * 3600)

    t = asyncio.create_task(tarea())
    yield
    t.cancel()


app = crear_app("reports-service", lifespan=ciclo_de_vida)


# ---------------------------------------------------------------- utilidades

def _ctx(denuncia_id, campo: str) -> str:
    return f"denuncias:{campo}:{denuncia_id}"


def _ctx_mensaje(denuncia_id) -> str:
    return f"mensajes:cuerpo:{denuncia_id}"


def _mensajes(denuncia: Denuncia) -> list[MensajeSalida]:
    return [
        MensajeSalida(
            autor=m.autor_tipo,
            texto=descifrar_texto(m.cuerpo_cifrado, _ctx_mensaje(denuncia.id)),
            fecha=m.fecha,
        )
        for m in denuncia.mensajes
    ]


def _denuncia_por_codigo(sesion: Session, codigo: str) -> Denuncia:
    denuncia = sesion.scalar(select(Denuncia).where(Denuncia.codigo_hash == seg.hash_codigo(codigo)))
    if denuncia is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, CODIGO_NO_VALIDO)
    return denuncia


def _denuncia_de_gestor(sesion: Session, denuncia_id: uuid.UUID, gestor: UsuarioToken) -> Denuncia:
    """Comprobación de autorización en el servidor (E1): solo denuncias de su categoría."""
    denuncia = sesion.get(Denuncia, denuncia_id)
    if denuncia is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Denuncia no encontrada")
    if denuncia.categoria_id != gestor.categoria_id:
        registro.warning("Gestor intentó acceder a una denuncia de otra categoría")
        raise HTTPException(status.HTTP_403_FORBIDDEN, "No tiene permiso sobre esta denuncia")
    return denuncia


# ---------------------------------------------------------------- público (informante, sin cuenta)

@app.get("/api/reports/categorias", response_model=list[CategoriaSalida])
def categorias(sesion: Session = Depends(obtener_sesion)):
    return [CategoriaSalida(id=c.id, nombre=c.nombre) for c in sesion.scalars(select(Categoria).order_by(Categoria.id))]


@app.get("/api/reports/reto", response_model=RetoSalida)
def reto():
    return RetoSalida(reto=seg.nuevo_reto(), dificultad=seg.DIFICULTAD)


@app.post("/api/reports/denuncias", response_model=AcuseSalida, status_code=status.HTTP_201_CREATED)
def enviar_denuncia(datos: DenunciaNueva, sesion: Session = Depends(obtener_sesion)):
    if not seg.verificar_reto(datos.reto, datos.nonce):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "La verificación anti-spam no es válida; recargue la página")
    if sesion.get(Categoria, datos.categoria_id) is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Categoría no válida")

    codigo = seg.generar_codigo()
    denuncia_id = uuid.uuid4()
    huella = sha256_hex(f"{datos.titulo}\n{datos.descripcion}")
    denuncia = Denuncia(
        id=denuncia_id,
        codigo_hash=seg.hash_codigo(codigo),
        categoria_id=datos.categoria_id,
        titulo_cifrado=cifrar(datos.titulo, _ctx(denuncia_id, "titulo")),
        descripcion_cifrada=cifrar(datos.descripcion, _ctx(denuncia_id, "descripcion")),
        contenido_sha256=huella,
        fecha_recepcion=date.today(),
    )
    sesion.add(denuncia)
    sesion.commit()
    # El código solo se devuelve aquí, una vez. Después solo existe su HMAC.
    return AcuseSalida(codigo=codigo, fecha_recepcion=denuncia.fecha_recepcion, huella=huella)


@app.post("/api/reports/seguimiento", response_model=SeguimientoSalida)
def seguimiento(datos: CodigoEntrada, sesion: Session = Depends(obtener_sesion)):
    d = _denuncia_por_codigo(sesion, datos.codigo)
    return SeguimientoSalida(
        categoria=d.categoria.nombre,
        titulo=descifrar_texto(d.titulo_cifrado, _ctx(d.id, "titulo")),
        descripcion=descifrar_texto(d.descripcion_cifrada, _ctx(d.id, "descripcion")),
        estado=d.estado,
        fecha_recepcion=d.fecha_recepcion,
        huella=d.contenido_sha256,
        mensajes=_mensajes(d),
    )


@app.post("/api/reports/seguimiento/mensajes", status_code=status.HTTP_201_CREATED)
def mensaje_informante(datos: MensajeInformante, sesion: Session = Depends(obtener_sesion)):
    d = _denuncia_por_codigo(sesion, datos.codigo)
    if d.estado in ("resuelta", "archivada"):
        raise HTTPException(status.HTTP_409_CONFLICT, "La denuncia está cerrada")
    sesion.add(
        Mensaje(denuncia_id=d.id, autor_tipo="informante", cuerpo_cifrado=cifrar(datos.texto, _ctx_mensaje(d.id)))
    )
    sesion.commit()
    return {"detail": "Mensaje enviado"}


# ---------------------------------------------------------------- gestores

@app.get("/api/reports/denuncias", response_model=list[DenunciaResumen])
def listar_denuncias(
    estado: str | None = Query(default=None, pattern="^(recibida|en_investigacion|resuelta|archivada)$"),
    gestor: UsuarioToken = Depends(solo_gestor),
    sesion: Session = Depends(obtener_sesion),
):
    consulta = select(Denuncia).where(Denuncia.categoria_id == gestor.categoria_id)
    if estado:
        consulta = consulta.where(Denuncia.estado == estado)
    consulta = consulta.order_by(Denuncia.fecha_recepcion.desc())
    return [
        DenunciaResumen(
            id=d.id,
            titulo=descifrar_texto(d.titulo_cifrado, _ctx(d.id, "titulo")),
            estado=d.estado,
            fecha_recepcion=d.fecha_recepcion,
        )
        for d in sesion.scalars(consulta)
    ]


@app.get("/api/reports/denuncias/{denuncia_id}", response_model=DenunciaDetalle)
def ver_denuncia(denuncia_id: uuid.UUID, gestor: UsuarioToken = Depends(solo_gestor), sesion: Session = Depends(obtener_sesion)):
    d = _denuncia_de_gestor(sesion, denuncia_id, gestor)
    seg.registrar_auditoria(sesion, gestor.id, "consultar_denuncia", d.id)
    sesion.commit()
    return DenunciaDetalle(
        id=d.id,
        categoria=d.categoria.nombre,
        titulo=descifrar_texto(d.titulo_cifrado, _ctx(d.id, "titulo")),
        descripcion=descifrar_texto(d.descripcion_cifrada, _ctx(d.id, "descripcion")),
        estado=d.estado,
        fecha_recepcion=d.fecha_recepcion,
        huella=d.contenido_sha256,
        mensajes=_mensajes(d),
    )


@app.patch("/api/reports/denuncias/{denuncia_id}", response_model=DenunciaResumen)
def cambiar_estado(
    denuncia_id: uuid.UUID,
    datos: CambioEstado,
    gestor: UsuarioToken = Depends(solo_gestor),
    sesion: Session = Depends(obtener_sesion),
):
    d = _denuncia_de_gestor(sesion, denuncia_id, gestor)
    d.estado = datos.estado
    if d.gestor_asignado_id is None:
        d.gestor_asignado_id = uuid.UUID(gestor.id)
    seg.registrar_auditoria(sesion, gestor.id, f"estado:{datos.estado}", d.id)
    sesion.commit()
    return DenunciaResumen(
        id=d.id, titulo=descifrar_texto(d.titulo_cifrado, _ctx(d.id, "titulo")), estado=d.estado, fecha_recepcion=d.fecha_recepcion
    )


@app.post("/api/reports/denuncias/{denuncia_id}/mensajes", status_code=status.HTTP_201_CREATED)
def mensaje_gestor(
    denuncia_id: uuid.UUID,
    datos: MensajeGestor,
    gestor: UsuarioToken = Depends(solo_gestor),
    sesion: Session = Depends(obtener_sesion),
):
    d = _denuncia_de_gestor(sesion, denuncia_id, gestor)
    sesion.add(
        Mensaje(
            denuncia_id=d.id,
            autor_tipo="gestor",
            gestor_id=uuid.UUID(gestor.id),
            cuerpo_cifrado=cifrar(datos.texto, _ctx_mensaje(d.id)),
        )
    )
    seg.registrar_auditoria(sesion, gestor.id, "enviar_mensaje", d.id)
    sesion.commit()
    return {"detail": "Mensaje enviado"}


# ---------------------------------------------------------------- administración
# El administrador gestiona categorías y auditoría, pero no puede leer denuncias.

@app.post("/api/reports/categorias", response_model=CategoriaSalida, status_code=status.HTTP_201_CREATED)
def crear_categoria(datos: CategoriaNueva, admin: UsuarioToken = Depends(solo_admin), sesion: Session = Depends(obtener_sesion)):
    if sesion.scalar(select(Categoria.id).where(Categoria.nombre == datos.nombre)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Ya existe esa categoría")
    categoria = Categoria(nombre=datos.nombre)
    sesion.add(categoria)
    seg.registrar_auditoria(sesion, admin.id, "crear_categoria")
    sesion.commit()
    return CategoriaSalida(id=categoria.id, nombre=categoria.nombre)


@app.get("/api/reports/auditoria", response_model=list[AuditoriaSalida])
def ver_auditoria(
    limite: int = Query(default=100, ge=1, le=500),
    _: UsuarioToken = Depends(solo_admin),
    sesion: Session = Depends(obtener_sesion),
):
    entradas = sesion.scalars(select(Auditoria).order_by(Auditoria.id.desc()).limit(limite))
    return [
        AuditoriaSalida(id=e.id, usuario_id=e.usuario_id, accion=e.accion, denuncia_id=e.denuncia_id, fecha=e.fecha, hash=e.hash)
        for e in entradas
    ]


@app.get("/api/reports/auditoria/verificar", response_model=VerificacionSalida)
def verificar_auditoria(_: UsuarioToken = Depends(solo_admin), sesion: Session = Depends(obtener_sesion)):
    correcta, total, erronea = seg.verificar_cadena(sesion)
    return VerificacionSalida(correcta=correcta, entradas=total, primera_entrada_erronea=erronea)


# ---------------------------------------------------------------- interno (solo otros microservicios)

@app.post("/internal/verificar-codigo", dependencies=[Depends(token_interno)])
def interno_verificar_codigo(datos: CodigoEntrada, sesion: Session = Depends(obtener_sesion)):
    d = _denuncia_por_codigo(sesion, datos.codigo)
    return {"denuncia_id": str(d.id), "abierta": d.estado not in ("resuelta", "archivada")}


@app.get("/internal/denuncias/{denuncia_id}/categoria", dependencies=[Depends(token_interno)])
def interno_categoria(denuncia_id: uuid.UUID, sesion: Session = Depends(obtener_sesion)):
    d = sesion.get(Denuncia, denuncia_id)
    if d is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Denuncia no encontrada")
    return {"categoria_id": d.categoria_id}


@app.post("/internal/auditoria", status_code=status.HTTP_201_CREATED, dependencies=[Depends(token_interno)])
def interno_auditoria(datos: AuditoriaInterna, sesion: Session = Depends(obtener_sesion)):
    seg.registrar_auditoria(sesion, datos.usuario_id, datos.accion, datos.denuncia_id)
    sesion.commit()
    return {"detail": "Registrado"}
