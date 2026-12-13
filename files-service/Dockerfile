FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

# Usuario sin privilegios: el proceso nunca se ejecuta como root (E3)
RUN useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app

# Carpeta del volumen de adjuntos, propiedad del usuario sin privilegios
RUN mkdir /data && chown app:app /data

WORKDIR /srv
COPY files-service/requirements.txt .
RUN pip install -r requirements.txt

COPY comun ./comun
COPY files-service/app ./app

USER app
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--no-server-header"]
