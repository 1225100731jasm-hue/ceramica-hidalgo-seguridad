"""
CONTROL: validación de entradas (lista blanca).

Regla general: todo lo que llega del cliente es hostil hasta demostrar lo
contrario. Se valida por LISTA BLANCA (qué SÍ se permite), no por lista negra.
- Se rechazan campos no esperados (evita "asignación masiva", p. ej. que el
  cliente mande su propio precio).
- Se exige el tipo exacto (un booleano no cuenta como entero).
- Se limitan rangos y longitudes.
- Los textos deben coincidir con un patrón permitido.
"""
import re


class ErrorValidacion(ValueError):
    """Entrada que no cumple el esquema."""


# Patrones de lista blanca
PATRON_USUARIO = re.compile(r"[a-z0-9_]{3,30}")
PATRON_SKU = re.compile(r"[A-Z]{3}-\d{3}")
PATRON_OTP = re.compile(r"\d{6}")
PATRON_BUSQUEDA = re.compile(r"[\wáéíóúüñÁÉÍÓÚÜÑ \-]{1,40}")
# Comentario: letras, números y puntuación básica. Sin < > ' " ` ; ni \
PATRON_COMENTARIO = re.compile(r"[\wáéíóúüñÁÉÍÓÚÜÑ .,:()¿?¡!#/\-]{0,300}")
PATRON_BANCO = re.compile(r"[A-Za-záéíóúüñÁÉÍÓÚÜÑ .\-]{2,60}")
PATRON_CLABE = re.compile(r"\d{18}")

ESQUEMA_LOGIN = {
    "usuario": {"tipo": str, "max_len": 30, "patron": PATRON_USUARIO},
    "password": {"tipo": str, "max_len": 128},
    "otp": {"tipo": str, "max_len": 6, "patron": PATRON_OTP, "requerido": False},
}

ESQUEMA_PEDIDO = {
    "sku": {"tipo": str, "max_len": 7, "patron": PATRON_SKU},
    "cantidad": {"tipo": int, "min": 1, "max": 5000},
    "comentario": {"tipo": str, "min_len": 0, "max_len": 300,
                   "patron": PATRON_COMENTARIO, "requerido": False},
}

ESQUEMA_CLABE = {
    "clabe": {"tipo": str, "max_len": 18, "patron": PATRON_CLABE},
    "banco": {"tipo": str, "max_len": 60, "patron": PATRON_BANCO},
}

ESQUEMA_OTP = {
    "otp": {"tipo": str, "max_len": 6, "patron": PATRON_OTP},
}


def validar(datos, esquema: dict) -> dict:
    """Valida un diccionario contra un esquema y devuelve una copia limpia."""
    if not isinstance(datos, dict):
        raise ErrorValidacion("Se esperaba un objeto JSON")

    extras = set(datos) - set(esquema)
    if extras:
        raise ErrorValidacion("La petición contiene campos no permitidos")

    limpio = {}
    for campo, regla in esquema.items():
        if campo not in datos:
            if regla.get("requerido", True):
                raise ErrorValidacion(f"Falta el campo '{campo}'")
            continue
        valor = datos[campo]
        tipo = regla["tipo"]

        if tipo is int:
            # bool es subclase de int en Python; se excluye a propósito.
            if isinstance(valor, bool) or not isinstance(valor, int):
                raise ErrorValidacion(f"'{campo}' debe ser un número entero")
            if not regla["min"] <= valor <= regla["max"]:
                raise ErrorValidacion(
                    f"'{campo}' fuera de rango ({regla['min']} a {regla['max']})")
        elif tipo is str:
            if not isinstance(valor, str):
                raise ErrorValidacion(f"'{campo}' debe ser texto")
            valor = valor.strip()
            if not regla.get("min_len", 1) <= len(valor) <= regla["max_len"]:
                raise ErrorValidacion(f"'{campo}' tiene una longitud no permitida")
            patron = regla.get("patron")
            if patron is not None and not patron.fullmatch(valor):
                raise ErrorValidacion(f"'{campo}' contiene caracteres no permitidos")
        limpio[campo] = valor
    return limpio


def validar_busqueda(texto) -> str:
    if texto is None or not PATRON_BUSQUEDA.fullmatch(texto.strip()):
        raise ErrorValidacion("Búsqueda no válida: solo letras, números, espacios y guiones (máx. 40)")
    return texto.strip()


def clabe_valida(clabe: str) -> bool:
    """
    Verifica el dígito de control de una CLABE (18 dígitos, estándar Banxico):
    se multiplican los primeros 17 dígitos por los pesos 3,7,1 repetidos,
    se suma (cada producto módulo 10) y el control es (10 - suma mod 10) mod 10.
    """
    if not PATRON_CLABE.fullmatch(clabe or ""):
        return False
    pesos = [3, 7, 1] * 6
    suma = sum((int(d) * pesos[i]) % 10 for i, d in enumerate(clabe[:17]))
    return (10 - suma % 10) % 10 == int(clabe[17])
