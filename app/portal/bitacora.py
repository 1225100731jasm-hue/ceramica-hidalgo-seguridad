"""
CONTROL: registro de eventos de seguridad (bitácora).

Cada evento se escribe como una línea JSON en logs/seguridad.log, lista para
enviarse a un SIEM ligero (Wazuh / Graylog). Se registran: inicios de sesión
correctos y fallidos, bloqueos, entradas rechazadas, tokens inválidos,
intentos de acceso a datos de otro distribuidor, repeticiones (replay) y
solicitudes de cambio de cuenta bancaria.

Protecciones de la propia bitácora:
- Se eliminan caracteres de control (\\n, \\r, etc.) para evitar
  "inyección de logs" (que un atacante falsifique líneas).
- Se trunca cada valor a 200 caracteres.
- Nunca se registran contraseñas, tokens completos ni CLABEs completas.
"""
import json
import logging
import os
import re
import time
from logging.handlers import RotatingFileHandler

from flask import has_request_context, request

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_logger = logging.getLogger("seguridad")


def limpiar(valor, maximo: int = 200) -> str:
    texto = "" if valor is None else str(valor)
    return _CONTROL.sub(" ", texto)[:maximo]


class FormatoJSON(logging.Formatter):
    def format(self, record):
        datos = {
            "ts": time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(record.created)),
            "nivel": record.levelname,
            "evento": record.getMessage(),
        }
        datos.update(getattr(record, "datos", {}))
        return json.dumps(datos, ensure_ascii=False)


def configurar(ruta_log: str) -> None:
    carpeta = os.path.dirname(ruta_log)
    if carpeta:
        os.makedirs(carpeta, exist_ok=True)
    for h in list(_logger.handlers):
        _logger.removeHandler(h)
    archivo = RotatingFileHandler(ruta_log, maxBytes=5_000_000, backupCount=5, encoding="utf-8")
    archivo.setFormatter(FormatoJSON())
    consola = logging.StreamHandler()
    consola.setFormatter(FormatoJSON())
    _logger.addHandler(archivo)
    _logger.addHandler(consola)
    _logger.setLevel(logging.INFO)
    _logger.propagate = False


def evento(nombre: str, nivel: int = logging.INFO, **datos) -> None:
    """Registra un evento de seguridad con contexto de la petición."""
    if has_request_context():
        datos.setdefault("ip", request.remote_addr)
        datos.setdefault("metodo", request.method)
        datos.setdefault("ruta", request.path)
    limpio = {k: limpiar(v) for k, v in datos.items()}
    _logger.log(nivel, nombre, extra={"datos": limpio})
