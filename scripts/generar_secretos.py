#!/usr/bin/env python3
"""Genera los secretos (contraseñas y claves) y el certificado TLS de desarrollo.

Uso:  python3 scripts/generar_secretos.py
      python3 scripts/generar_secretos.py --forzar   (vuelve a generarlos todos)

Los ficheros se crean en ./secrets y ./certs, que están en .gitignore:
nunca se suben al repositorio.
"""
import argparse
import base64
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
DIR_SECRETOS = RAIZ / "secrets"
DIR_CERTS = RAIZ / "certs"

SECRETOS = {
    "db_root_password": lambda: secrets.token_urlsafe(32),
    "db_auth_password": lambda: secrets.token_urlsafe(32),
    "db_reports_password": lambda: secrets.token_urlsafe(32),
    "db_files_password": lambda: secrets.token_urlsafe(32),
    "jwt_secret": lambda: secrets.token_urlsafe(64),                       # 512 bits
    "data_key": lambda: base64.b64encode(secrets.token_bytes(32)).decode(),  # AES-256
    "codigo_pepper": lambda: secrets.token_urlsafe(32),
    "internal_token": lambda: secrets.token_urlsafe(48),
}


def generar_secretos(forzar: bool) -> None:
    DIR_SECRETOS.mkdir(exist_ok=True)
    os.chmod(DIR_SECRETOS, 0o700)
    for nombre, generador in SECRETOS.items():
        ruta = DIR_SECRETOS / f"{nombre}.txt"
        if ruta.exists() and not forzar:
            print(f"  = {ruta.name} ya existe")
            continue
        ruta.write_text(generador() + "\n", encoding="utf-8")
        # Legible dentro de los contenedores (usuario no root); la carpeta queda en 700.
        os.chmod(ruta, 0o644)
        print(f"  + {ruta.name}")


def generar_certificado(forzar: bool) -> None:
    DIR_CERTS.mkdir(exist_ok=True)
    crt, key = DIR_CERTS / "servidor.crt", DIR_CERTS / "servidor.key"
    if crt.exists() and key.exists() and not forzar:
        print("  = certificado ya existe")
        return
    orden = [
        "req", "-x509", "-newkey", "rsa:3072", "-sha256", "-days", "365", "-nodes",
        "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
    ]
    if shutil.which("openssl"):
        subprocess.run(["openssl", *orden, "-keyout", str(key), "-out", str(crt)], check=True, capture_output=True)
    elif shutil.which("docker"):
        # En Windows sin OpenSSL se usa un contenedor temporal con OpenSSL.
        subprocess.run(
            ["docker", "run", "--rm", "-v", f"{DIR_CERTS}:/certs", "alpine/openssl", *orden,
             "-keyout", "/certs/servidor.key", "-out", "/certs/servidor.crt"],
            check=True, capture_output=True,
        )
    else:
        sys.exit("No se encuentra openssl ni docker para generar el certificado")
    os.chmod(key, 0o644)
    print("  + certificado autofirmado para localhost (365 días)")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--forzar", action="store_true", help="sobrescribir los secretos existentes")
    parser.add_argument("--sin-certificado", action="store_true", help="no generar el certificado TLS")
    args = parser.parse_args()
    print("Secretos:")
    generar_secretos(args.forzar)
    if not args.sin_certificado:
        print("Certificado TLS:")
        generar_certificado(args.forzar)
    print("Listo.")


if __name__ == "__main__":
    main()
