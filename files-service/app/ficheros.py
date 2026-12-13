"""Validación de adjuntos y eliminación de metadatos (amenazas T4, I2 y D2)."""
import io
import re
import unicodedata

import pikepdf
from PIL import Image

TAM_MAXIMO = 10 * 1024 * 1024  # 10 MB
MAX_ADJUNTOS_POR_DENUNCIA = 5
Image.MAX_IMAGE_PIXELS = 40_000_000  # evita "bombas" de descompresión

FIRMAS = {
    b"\xff\xd8\xff": "image/jpeg",
    b"\x89PNG\r\n\x1a\n": "image/png",
    b"%PDF-": "application/pdf",
}
EXTENSIONES = {"image/jpeg": ".jpg", "image/png": ".png", "application/pdf": ".pdf"}


class FicheroNoValido(Exception):
    pass


def detectar_tipo(contenido: bytes) -> str:
    """El tipo se decide por los primeros bytes del fichero, no por su nombre ni por la cabecera."""
    for firma, tipo in FIRMAS.items():
        if contenido.startswith(firma):
            return tipo
    raise FicheroNoValido("Tipo de fichero no permitido (solo JPG, PNG o PDF)")


def _limpiar_imagen(contenido: bytes, tipo: str) -> bytes:
    try:
        with Image.open(io.BytesIO(contenido)) as imagen:
            imagen.load()
            # Se vuelve a codificar la imagen sin pasar EXIF, GPS, autor ni comentarios.
            salida = io.BytesIO()
            if tipo == "image/jpeg":
                limpia = imagen.convert("RGB")
                limpia.info.clear()
                limpia.save(salida, "JPEG", quality=92)
            else:
                limpia = imagen.copy()
                limpia.info.clear()
                limpia.save(salida, "PNG")
            return salida.getvalue()
    except (Image.DecompressionBombError, OSError, ValueError) as error:
        raise FicheroNoValido("La imagen está dañada o no es válida") from error


def _limpiar_pdf(contenido: bytes) -> bytes:
    try:
        with pikepdf.open(io.BytesIO(contenido)) as pdf:
            # Se borran el diccionario de información (autor, programa, fechas) y los metadatos XMP.
            if "/Info" in pdf.trailer:
                del pdf.trailer["/Info"]
            if "/Metadata" in pdf.Root:
                del pdf.Root["/Metadata"]
            salida = io.BytesIO()
            pdf.save(salida, deterministic_id=True)
            return salida.getvalue()
    except pikepdf.PdfError as error:
        raise FicheroNoValido("El PDF está dañado o no es válido") from error


def limpiar_metadatos(contenido: bytes, tipo: str) -> bytes:
    if tipo == "application/pdf":
        return _limpiar_pdf(contenido)
    return _limpiar_imagen(contenido, tipo)


def nombre_seguro(nombre: str | None, tipo: str) -> str:
    """Nombre para mostrar al gestor: sin rutas ni caracteres raros, con la extensión real."""
    base = unicodedata.normalize("NFKC", (nombre or "adjunto").rsplit("/", 1)[-1].rsplit("\\", 1)[-1])
    base = re.sub(r"[^\w\-. ]", "_", base).strip(" .")[:80] or "adjunto"
    base = base.rsplit(".", 1)[0] if "." in base else base
    return base + EXTENSIONES[tipo]
