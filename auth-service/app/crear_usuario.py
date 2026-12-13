"""Crea el primer administrador (o un gestor) desde la línea de comandos.

Uso dentro del contenedor:
    docker compose exec auth-service python -m app.crear_usuario --email admin@empresa.es --rol admin
    docker compose exec auth-service python -m app.crear_usuario --email gestor@empresa.es --rol gestor --categoria 1

La contraseña se pide por teclado y no queda en el historial de la terminal.
"""
import argparse
import getpass
import sys

from sqlalchemy import select

from comun.bd import crear_sesiones

from .modelos import ROL_ADMIN, ROL_GESTOR, Usuario
from .seguridad import hashear_password


def main() -> int:
    parser = argparse.ArgumentParser(description="Crear un usuario del canal de denuncias")
    parser.add_argument("--email", required=True)
    parser.add_argument("--rol", choices=["admin", "gestor"], required=True)
    parser.add_argument("--categoria", type=int, help="Categoría del gestor (obligatoria para gestores)")
    parser.add_argument("--password-stdin", action="store_true", help="Leer la contraseña de la entrada estándar")
    args = parser.parse_args()

    if args.rol == "gestor" and not args.categoria:
        print("Un gestor necesita --categoria", file=sys.stderr)
        return 1

    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\n")
    else:
        password = getpass.getpass("Contraseña (mínimo 12 caracteres): ")
        if password != getpass.getpass("Repite la contraseña: "):
            print("Las contraseñas no coinciden", file=sys.stderr)
            return 1
    if len(password) < 12:
        print("La contraseña debe tener al menos 12 caracteres", file=sys.stderr)
        return 1

    sesiones = crear_sesiones()
    with sesiones() as sesion:
        email = args.email.strip().lower()
        if sesion.scalar(select(Usuario.id).where(Usuario.email == email)):
            print("Ya existe un usuario con ese email", file=sys.stderr)
            return 1
        sesion.add(
            Usuario(
                email=email,
                password_hash=hashear_password(password),
                rol_id=ROL_ADMIN if args.rol == "admin" else ROL_GESTOR,
                categoria_id=None if args.rol == "admin" else args.categoria,
            )
        )
        sesion.commit()
    print(f"Usuario {email} creado con rol {args.rol}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
