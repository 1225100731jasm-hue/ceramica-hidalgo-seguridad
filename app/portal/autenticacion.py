"""
CONTROLES: autenticación por token, verificación en dos pasos (TOTP),
bloqueo contra fuerza bruta y revocación de tokens.

- Token JWT firmado con HMAC-SHA256, vida de 15 minutos, con emisor (iss),
  audiencia (aud) e identificador único (jti) para poder revocarlo.
- Solo se acepta el algoritmo HS256: se rechaza "alg: none" y cualquier otro.
- TOTP (RFC 6238) para cuentas de administrador: el mismo estándar que usan
  Google Authenticator / Microsoft Authenticator.
- Bloqueo: 5 fallos por usuario o 20 por IP -> 15 minutos bloqueado.
"""
import base64
import datetime as dt
import hashlib
import hmac
import logging
import struct
import time
import uuid
from functools import wraps

import jwt
from flask import current_app, g, jsonify, request

from . import bitacora

EMISOR = "ceramica-hidalgo-portal"
AUDIENCIA = "portal-distribuidores"


# ----------------------------------------------------------------- TOTP (2FA)
def totp(secreto_b32: str, instante: float | None = None, paso: int = 30, digitos: int = 6) -> str:
    clave = base64.b32decode(secreto_b32.upper() + "=" * (-len(secreto_b32) % 8))
    contador = int((instante if instante is not None else time.time()) // paso)
    resumen = hmac.new(clave, struct.pack(">Q", contador), hashlib.sha1).digest()
    desplazamiento = resumen[-1] & 0x0F
    codigo = (struct.unpack(">I", resumen[desplazamiento:desplazamiento + 4])[0] & 0x7FFFFFFF)
    return f"{codigo % (10 ** digitos):0{digitos}d}"


def verificar_totp(secreto_b32: str, codigo: str | None, ventana: int = 1) -> bool:
    """Acepta el código actual y +/- 1 periodo (30 s) por desfase de reloj."""
    if not codigo:
        return False
    ahora = time.time()
    return any(
        hmac.compare_digest(totp(secreto_b32, ahora + i * 30), codigo)
        for i in range(-ventana, ventana + 1)
    )


# ------------------------------------------------- Bloqueo por fuerza bruta
def esta_bloqueado(con, clave: str) -> bool:
    fila = con.execute(
        "SELECT bloqueado_hasta FROM intentos_login WHERE clave = ?", (clave,)
    ).fetchone()
    return bool(fila) and fila["bloqueado_hasta"] > time.time()


def registrar_fallo(con, clave: str, limite: int, minutos: int) -> bool:
    """Suma un fallo. Devuelve True si con este fallo la clave quedó bloqueada."""
    con.execute(
        "INSERT INTO intentos_login (clave, fallos) VALUES (?, 1) "
        "ON CONFLICT(clave) DO UPDATE SET fallos = fallos + 1",
        (clave,),
    )
    fallos = con.execute("SELECT fallos FROM intentos_login WHERE clave = ?", (clave,)).fetchone()[0]
    bloqueada = fallos >= limite
    if bloqueada:
        con.execute(
            "UPDATE intentos_login SET fallos = 0, bloqueado_hasta = ? WHERE clave = ?",
            (time.time() + minutos * 60, clave),
        )
    con.commit()
    return bloqueada


def limpiar_fallos(con, clave: str) -> None:
    con.execute("DELETE FROM intentos_login WHERE clave = ?", (clave,))
    con.commit()


# ------------------------------------------------------------- Tokens JWT
def emitir_token(fila_usuario) -> str:
    ahora = dt.datetime.now(dt.timezone.utc)
    carga = {
        "sub": fila_usuario["usuario"],
        "rol": fila_usuario["rol"],
        "dist": fila_usuario["distribuidor_id"],
        "iat": ahora,
        "exp": ahora + dt.timedelta(minutes=current_app.config["TOKEN_MINUTOS"]),
        "jti": uuid.uuid4().hex,
        "iss": EMISOR,
        "aud": AUDIENCIA,
    }
    return jwt.encode(carga, current_app.config["JWT_SECRET"], algorithm="HS256")


def _respuesta_401(motivo: str):
    bitacora.evento("TOKEN_INVALIDO", logging.WARNING, motivo=motivo)
    return jsonify(error="No autorizado"), 401


def requiere_token(*roles_permitidos):
    """Decorador: exige un token válido y, opcionalmente, un rol."""
    def decorador(vista):
        @wraps(vista)
        def envoltura(*args, **kwargs):
            cabecera = request.headers.get("Authorization", "")
            if not cabecera.startswith("Bearer "):
                return _respuesta_401("sin token")
            token = cabecera[7:].strip()
            try:
                carga = jwt.decode(
                    token,
                    current_app.config["JWT_SECRET"],
                    algorithms=["HS256"],          # lista blanca de algoritmos
                    audience=AUDIENCIA,
                    issuer=EMISOR,
                    options={"require": ["exp", "iat", "jti", "sub", "iss", "aud"]},
                )
            except jwt.ExpiredSignatureError:
                return _respuesta_401("token expirado")
            except jwt.InvalidTokenError as exc:
                return _respuesta_401(f"token inválido: {type(exc).__name__}")

            con = g.con
            if con.execute("SELECT 1 FROM tokens_revocados WHERE jti = ?", (carga["jti"],)).fetchone():
                return _respuesta_401("token revocado")
            if roles_permitidos and carga.get("rol") not in roles_permitidos:
                bitacora.evento("ACCESO_DENEGADO", logging.WARNING,
                                usuario=carga.get("sub"), motivo="rol insuficiente")
                return jsonify(error="Acceso denegado"), 403
            g.usuario = carga
            return vista(*args, **kwargs)
        return envoltura
    return decorador
