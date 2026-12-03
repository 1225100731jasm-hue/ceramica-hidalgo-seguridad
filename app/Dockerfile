# Imagen del portal seguro (modelo de implementación: contenedor)
FROM python:3.12-slim
# Usuario sin privilegios (mínimo privilegio dentro del contenedor)
RUN useradd --create-home --uid 10001 portal
WORKDIR /srv
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt gunicorn==23.0.0
COPY portal/ portal/
RUN mkdir -p datos logs && chown -R portal:portal /srv
USER portal
EXPOSE 8000
# Los secretos NO se copian en la imagen: llegan como variables de entorno
# en tiempo de ejecución (docker compose --env-file / secretos del proveedor).
CMD ["gunicorn", "-w", "2", "-b", "0.0.0.0:8000", "portal.app:create_app()"]
