"""
Base de datos del portal (SQLite para laboratorio).

CONTROL: consultas parametrizadas. TODAS las consultas usan marcadores "?";
el texto del usuario nunca se concatena dentro del SQL.

Las contraseñas iniciales de los usuarios de laboratorio se leen de variables
de entorno (generadas por generar_env.py) y se guardan solo como hash
(scrypt, con sal) mediante werkzeug.security.
"""
import os
import sqlite3

from werkzeug.security import generate_password_hash

ESQUEMA = """
CREATE TABLE IF NOT EXISTS distribuidores (
    id INTEGER PRIMARY KEY,
    razon_social TEXT NOT NULL,
    id_fiscal TEXT NOT NULL,
    pais TEXT NOT NULL,
    clabe_mascara TEXT
);
CREATE TABLE IF NOT EXISTS usuarios (
    id INTEGER PRIMARY KEY,
    usuario TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    rol TEXT NOT NULL CHECK (rol IN ('admin', 'distribuidor')),
    distribuidor_id INTEGER REFERENCES distribuidores(id),
    totp_secret TEXT,
    activo INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS productos (
    sku TEXT PRIMARY KEY,
    nombre TEXT NOT NULL,
    linea TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS precios (
    distribuidor_id INTEGER NOT NULL REFERENCES distribuidores(id),
    sku TEXT NOT NULL REFERENCES productos(sku),
    precio_usd REAL NOT NULL,
    PRIMARY KEY (distribuidor_id, sku)
);
CREATE TABLE IF NOT EXISTS pedidos (
    id INTEGER PRIMARY KEY,
    distribuidor_id INTEGER,
    sku TEXT,
    cantidad,
    precio_unitario,
    comentario TEXT,
    request_id TEXT,
    creado TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS solicitudes_cuenta (
    id INTEGER PRIMARY KEY,
    distribuidor_id INTEGER NOT NULL,
    clabe_mascara TEXT NOT NULL,
    banco TEXT NOT NULL,
    estado TEXT NOT NULL,
    solicitado_por TEXT NOT NULL,
    aprobado_por TEXT,
    creado TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS intentos_login (
    clave TEXT PRIMARY KEY,
    fallos INTEGER NOT NULL DEFAULT 0,
    bloqueado_hasta REAL NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS nonces (
    request_id TEXT PRIMARY KEY,
    usuario TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS tokens_revocados (
    jti TEXT PRIMARY KEY,
    exp REAL NOT NULL
);
"""

# Datos ficticios de laboratorio (no son datos reales).
DISTRIBUIDORES = [
    (1, "Southwest Pottery Supply LLC", "US-TAX-XX-1234567", "Estados Unidos", "**** 0921"),
    (2, "Hoteles y Decoración del Norte SA de CV", "HDN150312AB1", "México", "**** 4410"),
]
PRODUCTOS = [
    ("TAL-001", "Plato talavera 30 cm", "Talavera"),
    ("TAL-002", "Tibor talavera 45 cm", "Talavera"),
    ("GRE-001", "Taza gres azul cobalto", "Gres alta temperatura"),
    ("GRE-002", "Juego de vajilla gres 16 piezas", "Gres alta temperatura"),
    ("AZU-001", "Azulejo decorativo 10x10", "Azulejo"),
]
# Lista de precios DIFERENTE por cliente (el caso dice que todos veían la misma).
PRECIOS = [
    (1, "TAL-001", 18.50), (1, "TAL-002", 96.00), (1, "GRE-001", 6.20),
    (1, "GRE-002", 74.00), (1, "AZU-001", 1.10),
    (2, "TAL-001", 21.00), (2, "TAL-002", 105.00), (2, "GRE-001", 7.10),
    (2, "GRE-002", 82.50), (2, "AZU-001", 1.35),
]
# (usuario, rol, distribuidor, variable de entorno con su contraseña, usa 2FA)
USUARIOS = [
    ("admin_ti", "admin", None, "SEED_ADMIN_PASSWORD", True),
    ("dist_texas", "distribuidor", 1, "SEED_DIST_TEXAS_PASSWORD", False),
    ("dist_monterrey", "distribuidor", 2, "SEED_DIST_MTY_PASSWORD", False),
]


def conectar(ruta: str) -> sqlite3.Connection:
    con = sqlite3.connect(ruta, timeout=5)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys = ON")
    return con


def inicializar(ruta: str) -> None:
    """Crea el esquema y los datos de laboratorio si la BD está vacía."""
    carpeta = os.path.dirname(ruta)
    if carpeta:
        os.makedirs(carpeta, exist_ok=True)
    con = conectar(ruta)
    try:
        con.executescript(ESQUEMA)
        if con.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0]:
            return
        con.executemany("INSERT INTO distribuidores VALUES (?,?,?,?,?)", DISTRIBUIDORES)
        con.executemany("INSERT INTO productos VALUES (?,?,?)", PRODUCTOS)
        con.executemany("INSERT INTO precios VALUES (?,?,?)", PRECIOS)
        totp = os.environ.get("ADMIN_TOTP_SECRET")
        for usuario, rol, dist, var, usa_2fa in USUARIOS:
            password = os.environ.get(var)
            if not password:
                raise RuntimeError(f"Falta {var}. Ejecuta primero: python generar_env.py")
            con.execute(
                "INSERT INTO usuarios (usuario, password_hash, rol, distribuidor_id, totp_secret)"
                " VALUES (?,?,?,?,?)",
                (usuario, generate_password_hash(password), rol, dist, totp if usa_2fa else None),
            )
        con.commit()
    finally:
        con.close()
