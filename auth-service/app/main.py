"""auth-service: login, JWT, refresh tokens, MFA y gestión de gestores."""
import logging
import os
import uuid
from datetime import timedelta

from fastapi import Cookie, Depends, HTTPException, Response, status
from sqlalchemy import select, update
from sqlalchemy.orm import Session

from comun.app import crear_app
from comun.bd import crear_sesiones, dependencia_sesion
from comun.cifrado import cifrar, descifrar_texto
from comun.dependencias import UsuarioToken, solo_admin, usuario_actual
from comun.internos import registrar_auditoria
from comun.tokens import DURACION_ACCESS, crear_access_token

from . import seguridad as seg
from .esquemas import (
    CodigoMfaEntrada,
    GestorCambios,
    GestorNuevo,
    LoginEntrada,
    MfaConfiguracionSalida,
    TokenSalida,
    UsuarioSalida,
)
from .modelos import ROL_ADMIN, ROL_GESTOR, RefreshToken, Usuario

app = crear_app("auth-service")
registro = logging.getLogger("auth-service")
obtener_sesion = dependencia_sesion(crear_sesiones())

COOKIE_REFRESH = "refresh_token"
COOKIE_SEGURA = os.environ.get("COOKIE_SECURE", "1") == "1"
ERROR_LOGIN = "Credenciales incorrectas o cuenta bloqueada temporalmente"


# ---------------------------------------------------------------- utilidades

def _contexto_mfa(usuario: Usuario) -> str:
    return f"usuarios:mfa:{usuario.id}"


def _poner_cookie_refresh(respuesta: Response, token: str) -> None:
    respuesta.set_cookie(
        COOKIE_REFRESH,
        token,
        max_age=int(seg.DURACION_REFRESH.total_seconds()),
        httponly=True,              # inaccesible desde JavaScript (I5)
        secure=COOKIE_SEGURA,       # solo por HTTPS (I4)
        samesite="strict",          # no se envía desde otros sitios (CSRF)
        path="/api/auth",
    )


def _borrar_cookie_refresh(respuesta: Response) -> None:
    respuesta.delete_cookie(COOKIE_REFRESH, path="/api/auth", secure=COOKIE_SEGURA, httponly=True, samesite="strict")


def _emitir_sesion(sesion: Session, usuario: Usuario, respuesta: Response) -> TokenSalida:
    token, token_hash, expira = seg.nuevo_refresh_token()
    sesion.add(RefreshToken(usuario_id=usuario.id, token_hash=token_hash, expira_en=expira))
    sesion.commit()
    _poner_cookie_refresh(respuesta, token)
    return TokenSalida(
        access_token=crear_access_token(str(usuario.id), usuario.rol.nombre, usuario.categoria_id, usuario.mfa_activo),
        expira_en=DURACION_ACCESS,
        rol=usuario.rol.nombre,
        mfa_activo=usuario.mfa_activo,
        debe_configurar_mfa=usuario.rol_id == ROL_ADMIN and not usuario.mfa_activo,
    )


def _revocar_todos(sesion: Session, usuario_id: uuid.UUID) -> None:
    sesion.execute(update(RefreshToken).where(RefreshToken.usuario_id == usuario_id).values(revocado=True))


def _registrar_fallo(sesion: Session, usuario: Usuario) -> None:
    usuario.intentos_fallidos += 1
    minutos = seg.minutos_de_bloqueo(usuario.intentos_fallidos)
    if minutos:
        usuario.bloqueado_hasta = seg.ahora() + timedelta(minutes=minutos)
        registro.warning("Cuenta bloqueada %s minutos tras %s intentos", minutos, usuario.intentos_fallidos)
    sesion.commit()


def _salida_usuario(u: Usuario) -> UsuarioSalida:
    return UsuarioSalida(
        id=u.id,
        email=u.email,
        rol=u.rol.nombre,
        categoria_id=u.categoria_id,
        mfa_activo=u.mfa_activo,
        activo=u.activo,
        bloqueado=bool(u.bloqueado_hasta and u.bloqueado_hasta > seg.ahora()),
    )


def _auditar(usuario_id: str, accion: str) -> None:
    try:
        registrar_auditoria(usuario_id, accion)
    except Exception:  # la acción ya está hecha; el fallo queda en el log interno
        registro.exception("No se pudo registrar la auditoría de '%s'", accion)


# ---------------------------------------------------------------- sesión

@app.post("/api/auth/login", response_model=TokenSalida)
def login(datos: LoginEntrada, respuesta: Response, sesion: Session = Depends(obtener_sesion)):
    usuario = sesion.scalar(select(Usuario).where(Usuario.email == datos.email.lower()))

    # Se verifica siempre la contraseña (con un hash ficticio si el email no existe)
    # para que el tiempo de respuesta no revele qué cuentas existen.
    password_ok = seg.verificar_password(usuario.password_hash if usuario else None, datos.password)

    if usuario is None or not usuario.activo:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, ERROR_LOGIN)
    if usuario.bloqueado_hasta and usuario.bloqueado_hasta > seg.ahora():
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, ERROR_LOGIN)
    if not password_ok:
        _registrar_fallo(sesion, usuario)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, ERROR_LOGIN)

    if usuario.mfa_activo:
        if not datos.codigo_mfa:
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, "mfa_requerido")
        secreto = descifrar_texto(usuario.mfa_secreto_cifrado, _contexto_mfa(usuario))
        if not seg.verificar_codigo_mfa(secreto, datos.codigo_mfa):
            _registrar_fallo(sesion, usuario)
            raise HTTPException(status.HTTP_401_UNAUTHORIZED, ERROR_LOGIN)

    usuario.intentos_fallidos = 0
    usuario.bloqueado_hasta = None
    if seg.necesita_rehash(usuario.password_hash):
        usuario.password_hash = seg.hashear_password(datos.password)
    return _emitir_sesion(sesion, usuario, respuesta)


@app.post("/api/auth/refresh", response_model=TokenSalida)
def refrescar(
    respuesta: Response,
    refresh_token: str | None = Cookie(default=None),
    sesion: Session = Depends(obtener_sesion),
):
    if not refresh_token:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sesión no iniciada")

    guardado = sesion.scalar(select(RefreshToken).where(RefreshToken.token_hash == seg.hash_refresh(refresh_token)))
    if guardado is None:
        _borrar_cookie_refresh(respuesta)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sesión no válida")

    if guardado.revocado:
        # Un refresh token ya usado vuelve a aparecer: posible robo.
        # Se cierran todas las sesiones de ese usuario.
        registro.warning("Reutilización de refresh token detectada; se revocan todas las sesiones")
        _revocar_todos(sesion, guardado.usuario_id)
        sesion.commit()
        _borrar_cookie_refresh(respuesta)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sesión no válida")

    usuario = sesion.get(Usuario, guardado.usuario_id)
    if guardado.expira_en <= seg.ahora() or usuario is None or not usuario.activo:
        guardado.revocado = True
        sesion.commit()
        _borrar_cookie_refresh(respuesta)
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Sesión caducada")

    guardado.revocado = True  # rotación: cada refresh token sirve una sola vez
    return _emitir_sesion(sesion, usuario, respuesta)


@app.post("/api/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    respuesta: Response,
    refresh_token: str | None = Cookie(default=None),
    sesion: Session = Depends(obtener_sesion),
):
    if refresh_token:
        sesion.execute(
            update(RefreshToken)
            .where(RefreshToken.token_hash == seg.hash_refresh(refresh_token))
            .values(revocado=True)
        )
        sesion.commit()
    _borrar_cookie_refresh(respuesta)
    respuesta.status_code = status.HTTP_204_NO_CONTENT
    return respuesta


@app.get("/api/auth/yo", response_model=UsuarioSalida)
def yo(actual: UsuarioToken = Depends(usuario_actual), sesion: Session = Depends(obtener_sesion)):
    usuario = sesion.get(Usuario, uuid.UUID(actual.id))
    if usuario is None or not usuario.activo:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "No autenticado")
    return _salida_usuario(usuario)


# ---------------------------------------------------------------- MFA

@app.post("/api/auth/mfa/configurar", response_model=MfaConfiguracionSalida)
def configurar_mfa(actual: UsuarioToken = Depends(usuario_actual), sesion: Session = Depends(obtener_sesion)):
    usuario = sesion.get(Usuario, uuid.UUID(actual.id))
    if usuario is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "No autenticado")
    if usuario.mfa_activo:
        raise HTTPException(status.HTTP_409_CONFLICT, "MFA ya está activado")
    secreto = seg.nuevo_secreto_mfa()
    usuario.mfa_secreto_cifrado = cifrar(secreto, _contexto_mfa(usuario))
    sesion.commit()
    return MfaConfiguracionSalida(secreto=secreto, uri=seg.uri_mfa(secreto, usuario.email))


@app.post("/api/auth/mfa/activar", response_model=TokenSalida)
def activar_mfa(
    datos: CodigoMfaEntrada,
    respuesta: Response,
    actual: UsuarioToken = Depends(usuario_actual),
    sesion: Session = Depends(obtener_sesion),
):
    usuario = sesion.get(Usuario, uuid.UUID(actual.id))
    if usuario is None or usuario.mfa_secreto_cifrado is None or usuario.mfa_activo:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Primero hay que configurar MFA")
    secreto = descifrar_texto(usuario.mfa_secreto_cifrado, _contexto_mfa(usuario))
    if not seg.verificar_codigo_mfa(secreto, datos.codigo):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Código incorrecto")
    usuario.mfa_activo = True
    _revocar_todos(sesion, usuario.id)  # las sesiones anteriores se abrieron sin MFA
    salida = _emitir_sesion(sesion, usuario, respuesta)
    _auditar(actual.id, "activar_mfa")
    return salida


# ---------------------------------------------------------------- administración de gestores

@app.get("/api/auth/usuarios", response_model=list[UsuarioSalida])
def listar_usuarios(_: UsuarioToken = Depends(solo_admin), sesion: Session = Depends(obtener_sesion)):
    usuarios = sesion.scalars(select(Usuario).order_by(Usuario.rol_id, Usuario.email)).all()
    return [_salida_usuario(u) for u in usuarios]


@app.post("/api/auth/usuarios", response_model=UsuarioSalida, status_code=status.HTTP_201_CREATED)
def crear_gestor(datos: GestorNuevo, admin: UsuarioToken = Depends(solo_admin), sesion: Session = Depends(obtener_sesion)):
    email = datos.email.lower()
    if sesion.scalar(select(Usuario.id).where(Usuario.email == email)):
        raise HTTPException(status.HTTP_409_CONFLICT, "Ya existe un usuario con ese email")
    usuario = Usuario(
        email=email,
        password_hash=seg.hashear_password(datos.password),
        rol_id=ROL_GESTOR,  # el rol lo fija el servidor, nunca el cliente
        categoria_id=datos.categoria_id,
    )
    sesion.add(usuario)
    sesion.commit()
    sesion.refresh(usuario)
    _auditar(admin.id, "crear_gestor")
    return _salida_usuario(usuario)


@app.patch("/api/auth/usuarios/{usuario_id}", response_model=UsuarioSalida)
def modificar_gestor(
    usuario_id: uuid.UUID,
    datos: GestorCambios,
    admin: UsuarioToken = Depends(solo_admin),
    sesion: Session = Depends(obtener_sesion),
):
    usuario = sesion.get(Usuario, usuario_id)
    if usuario is None or usuario.rol_id != ROL_GESTOR:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Gestor no encontrado")
    if datos.activo is not None:
        usuario.activo = datos.activo
        if not datos.activo:
            _revocar_todos(sesion, usuario.id)
    if datos.categoria_id is not None:
        usuario.categoria_id = datos.categoria_id
        _revocar_todos(sesion, usuario.id)  # su token antiguo lleva la categoría anterior
    if datos.desbloquear:
        usuario.intentos_fallidos = 0
        usuario.bloqueado_hasta = None
    sesion.commit()
    _auditar(admin.id, "modificar_gestor")
    return _salida_usuario(usuario)
