"""
Configuración del Portal de Distribuidores - Cerámica Hidalgo.

CONTROL: secretos en variables de entorno.
Ningún secreto vive en el código. Se leen de variables de entorno (o de un
archivo .env que NUNCA se sube al repositorio; ver .gitignore). Si falta un
secreto o es débil, la aplicación se niega a arrancar ("fail closed").
"""
import os

from dotenv import load_dotenv

# Carga .env si existe (solo en laboratorio / desarrollo).
load_dotenv()

LONGITUD_MINIMA_SECRETO = 32


class ErrorConfiguracion(RuntimeError):
    """Se lanza cuando falta una variable obligatoria o es insegura."""


def _obligatoria(nombre: str) -> str:
    valor = os.environ.get(nombre, "")
    if not valor:
        raise ErrorConfiguracion(f"Falta la variable de entorno obligatoria {nombre}")
    return valor


def cargar_config() -> dict:
    secreto = _obligatoria("JWT_SECRET")
    if len(secreto) < LONGITUD_MINIMA_SECRETO:
        raise ErrorConfiguracion(
            f"JWT_SECRET es demasiado corto (mínimo {LONGITUD_MINIMA_SECRETO} caracteres)"
        )
    return {
        "JWT_SECRET": secreto,
        "DB_PATH": os.environ.get("DB_PATH", "datos/portal_seguro.db"),
        "LOG_PATH": os.environ.get("LOG_PATH", "logs/seguridad.log"),
        # Tokens de vida corta: si alguien roba uno, sirve poco tiempo.
        "TOKEN_MINUTOS": int(os.environ.get("TOKEN_MINUTOS", "15")),
        # Bloqueo contra fuerza bruta.
        "MAX_INTENTOS_USUARIO": int(os.environ.get("MAX_INTENTOS_USUARIO", "5")),
        "MAX_INTENTOS_IP": int(os.environ.get("MAX_INTENTOS_IP", "20")),
        "BLOQUEO_MINUTOS": int(os.environ.get("BLOQUEO_MINUTOS", "15")),
        # Anti-repetición (replay) de pedidos: ventana de 5 minutos.
        "VENTANA_REPLAY_SEG": int(os.environ.get("VENTANA_REPLAY_SEG", "300")),
        # Tamaño máximo del cuerpo de la petición (16 KB) contra cargas gigantes.
        "MAX_CONTENT_LENGTH": 16 * 1024,
    }
