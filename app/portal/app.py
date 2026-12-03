"""
Portal de Distribuidores - Cerámica Hidalgo (VERSIÓN SEGURA)

API REST que sustituye al portal WordPress. Cada distribuidor ve SOLO su
lista de precios, levanta pedidos y solicita cambios de cuenta bancaria
(que nunca se aplican sin verificación por teléfono + aprobación con 2FA).

Controles aplicados (resumen; detalle en cada módulo):
  1. Validación de entradas por lista blanca ............. validacion.py
  2. Autenticación por token JWT de vida corta ........... autenticacion.py
  3. Secretos en variables de entorno .................... config.py
  4. Registro de eventos de seguridad .................... bitacora.py
  5. Bloqueo contra fuerza bruta (usuario e IP) .......... autenticacion.py
  6. Verificación en dos pasos (TOTP) para administradores
  7. Consultas SQL parametrizadas ........................ db.py / este archivo
  8. Autorización por objeto (anti-IDOR): cada quien ve lo suyo
  9. Anti-repetición (replay) de pedidos con X-Request-Id + X-Timestamp
 10. Cabeceras HTTP de seguridad y errores sin detalles internos

Ejecutar (laboratorio):  python -m portal.app   (desde la carpeta app/)
"""
import logging
import secrets
import sqlite3
import time
import uuid

from flask import Flask, g, jsonify, request
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

from . import bitacora, db
from .autenticacion import (emitir_token, esta_bloqueado, limpiar_fallos,
                            registrar_fallo, requiere_token, verificar_totp)
from .config import cargar_config
from .validacion import (ESQUEMA_CLABE, ESQUEMA_LOGIN, ESQUEMA_OTP,
                         ESQUEMA_PEDIDO, ErrorValidacion, clabe_valida,
                         validar, validar_busqueda)


def create_app(config_extra: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.update(cargar_config())
    if config_extra:
        app.config.update(config_extra)

    bitacora.configurar(app.config["LOG_PATH"])
    db.inicializar(app.config["DB_PATH"])

    # Hash ficticio: si el usuario no existe se verifica contra este hash para
    # que la respuesta tarde lo mismo (evita enumerar usuarios por tiempo).
    hash_ficticio = generate_password_hash(secrets.token_hex(16))

    # ------------------------------------------------------------ utilidades
    @app.before_request
    def abrir_bd():
        g.con = db.conectar(app.config["DB_PATH"])

    @app.teardown_request
    def cerrar_bd(_exc):
        con = g.pop("con", None)
        if con is not None:
            con.close()

    @app.after_request
    def cabeceras_seguridad(resp):
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store"
        # En producción (detrás de TLS) también:
        resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        return resp

    def leer_json():
        if not request.is_json:
            raise ErrorValidacion("Content-Type debe ser application/json")
        datos = request.get_json(silent=True)
        if datos is None:
            raise ErrorValidacion("JSON mal formado")
        return datos

    @app.errorhandler(ErrorValidacion)
    def error_validacion(exc):
        bitacora.evento("ENTRADA_RECHAZADA", logging.WARNING,
                        usuario=getattr(g, "usuario", {}).get("sub"), motivo=str(exc))
        codigo = 415 if "Content-Type" in str(exc) else 400
        return jsonify(error=str(exc)), codigo

    @app.errorhandler(HTTPException)
    def error_http(exc):
        if exc.code == 413:
            bitacora.evento("ENTRADA_RECHAZADA", logging.WARNING, motivo="cuerpo demasiado grande")
        return jsonify(error=exc.name), exc.code

    @app.errorhandler(Exception)
    def error_interno(exc):
        # Nunca se devuelve la traza al cliente; se registra internamente.
        bitacora.evento("ERROR_INTERNO", logging.ERROR, tipo=type(exc).__name__)
        return jsonify(error="Error interno"), 500

    # ---------------------------------------------------------------- rutas
    @app.get("/api/salud")
    def salud():
        return jsonify(estado="ok")

    @app.post("/api/login")
    def login():
        ip = request.remote_addr or "desconocida"
        clave_ip = f"ip:{ip}"
        if esta_bloqueado(g.con, clave_ip):
            bitacora.evento("LOGIN_BLOQUEADO", logging.WARNING, motivo="IP bloqueada")
            return jsonify(error="Demasiados intentos. Intenta más tarde."), 429
        try:
            datos = validar(leer_json(), ESQUEMA_LOGIN)
        except ErrorValidacion:
            registrar_fallo(g.con, clave_ip, app.config["MAX_INTENTOS_IP"], app.config["BLOQUEO_MINUTOS"])
            raise

        usuario = datos["usuario"]
        clave_usuario = f"u:{usuario}"
        if esta_bloqueado(g.con, clave_usuario):
            bitacora.evento("LOGIN_BLOQUEADO", logging.WARNING, usuario=usuario, motivo="cuenta bloqueada")
            return jsonify(error="Demasiados intentos. Intenta más tarde."), 429

        fila = g.con.execute(
            "SELECT * FROM usuarios WHERE usuario = ? AND activo = 1", (usuario,)
        ).fetchone()
        ok = check_password_hash(fila["password_hash"] if fila else hash_ficticio, datos["password"])
        ok = ok and fila is not None
        motivo = "credenciales"
        if ok and fila["totp_secret"]:
            if not verificar_totp(fila["totp_secret"], datos.get("otp")):
                ok, motivo = False, "2FA"

        if not ok:
            bloqueado_u = registrar_fallo(g.con, clave_usuario, app.config["MAX_INTENTOS_USUARIO"],
                                          app.config["BLOQUEO_MINUTOS"])
            registrar_fallo(g.con, clave_ip, app.config["MAX_INTENTOS_IP"], app.config["BLOQUEO_MINUTOS"])
            bitacora.evento("LOGIN_FALLIDO", logging.WARNING, usuario=usuario, motivo=motivo)
            if bloqueado_u:
                bitacora.evento("CUENTA_BLOQUEADA", logging.ERROR, usuario=usuario,
                                minutos=app.config["BLOQUEO_MINUTOS"])
            # Mismo mensaje exista o no el usuario (no se revela nada).
            return jsonify(error="Credenciales inválidas"), 401

        limpiar_fallos(g.con, clave_usuario)
        bitacora.evento("LOGIN_OK", usuario=usuario, rol=fila["rol"])
        return jsonify(token=emitir_token(fila), expira_en_min=app.config["TOKEN_MINUTOS"])

    @app.post("/api/logout")
    @requiere_token()
    def logout():
        g.con.execute("INSERT OR IGNORE INTO tokens_revocados VALUES (?, ?)",
                      (g.usuario["jti"], g.usuario["exp"]))
        g.con.commit()
        bitacora.evento("LOGOUT", usuario=g.usuario["sub"])
        return jsonify(mensaje="Sesión cerrada")

    @app.get("/api/productos")
    @requiere_token()
    def productos():
        if set(request.args) - {"buscar"}:
            raise ErrorValidacion("Parámetros no permitidos")
        texto = request.args.get("buscar")
        if texto is None:
            filas = g.con.execute("SELECT sku, nombre, linea FROM productos ORDER BY sku").fetchall()
        else:
            texto = validar_busqueda(texto)
            filas = g.con.execute(
                "SELECT sku, nombre, linea FROM productos WHERE nombre LIKE ? ORDER BY sku",
                (f"%{texto}%",),
            ).fetchall()
        return jsonify(productos=[dict(f) for f in filas])

    @app.get("/api/precios")
    @requiere_token("distribuidor", "admin")
    def precios():
        if set(request.args) - {"distribuidor_id"}:
            raise ErrorValidacion("Parámetros no permitidos")
        solicitado = request.args.get("distribuidor_id")
        if solicitado is not None and not solicitado.isdigit():
            raise ErrorValidacion("distribuidor_id debe ser numérico")

        if g.usuario["rol"] == "distribuidor":
            propio = g.usuario["dist"]
            # Autorización por objeto: un distribuidor SOLO ve su lista.
            if solicitado is not None and int(solicitado) != propio:
                bitacora.evento("ACCESO_DENEGADO", logging.WARNING, usuario=g.usuario["sub"],
                                motivo=f"intento de ver precios del distribuidor {solicitado}")
                return jsonify(error="Acceso denegado"), 403
            dist_id = propio
        else:
            if solicitado is None:
                raise ErrorValidacion("El administrador debe indicar distribuidor_id")
            dist_id = int(solicitado)

        filas = g.con.execute(
            "SELECT p.sku, pr.nombre, p.precio_usd FROM precios p "
            "JOIN productos pr ON pr.sku = p.sku WHERE p.distribuidor_id = ? ORDER BY p.sku",
            (dist_id,),
        ).fetchall()
        return jsonify(distribuidor_id=dist_id, precios=[dict(f) for f in filas])

    @app.post("/api/pedidos")
    @requiere_token("distribuidor")
    def crear_pedido():
        # --- Anti-replay: identificador único + marca de tiempo reciente
        rid = request.headers.get("X-Request-Id", "")
        ts = request.headers.get("X-Timestamp", "")
        try:
            if str(uuid.UUID(rid, version=4)) != rid.lower():
                raise ValueError
            ts_num = int(ts)
        except ValueError:
            raise ErrorValidacion("Cabeceras X-Request-Id (UUIDv4) y X-Timestamp (epoch) obligatorias")
        if abs(time.time() - ts_num) > app.config["VENTANA_REPLAY_SEG"]:
            bitacora.evento("REPLAY_SOSPECHOSO", logging.WARNING, usuario=g.usuario["sub"],
                            motivo="marca de tiempo fuera de ventana")
            return jsonify(error="Petición fuera de la ventana de tiempo permitida"), 400

        datos = validar(leer_json(), ESQUEMA_PEDIDO)
        dist_id = g.usuario["dist"]
        fila = g.con.execute(
            "SELECT precio_usd FROM precios WHERE distribuidor_id = ? AND sku = ?",
            (dist_id, datos["sku"]),
        ).fetchone()
        if fila is None:
            raise ErrorValidacion("SKU no disponible para este distribuidor")

        try:
            g.con.execute("INSERT INTO nonces VALUES (?, ?, ?)", (rid.lower(), g.usuario["sub"], time.time()))
        except sqlite3.IntegrityError:
            bitacora.evento("REPLAY_DETECTADO", logging.ERROR, usuario=g.usuario["sub"], request_id=rid)
            return jsonify(error="Petición duplicada (posible repetición)"), 409

        # El precio SIEMPRE sale de la base de datos, nunca del cliente.
        cur = g.con.execute(
            "INSERT INTO pedidos (distribuidor_id, sku, cantidad, precio_unitario, comentario, request_id)"
            " VALUES (?,?,?,?,?,?)",
            (dist_id, datos["sku"], datos["cantidad"], fila["precio_usd"],
             datos.get("comentario", ""), rid.lower()),
        )
        g.con.execute("DELETE FROM nonces WHERE ts < ?", (time.time() - 2 * app.config["VENTANA_REPLAY_SEG"],))
        g.con.commit()
        bitacora.evento("PEDIDO_CREADO", usuario=g.usuario["sub"], pedido=cur.lastrowid)
        return jsonify(pedido_id=cur.lastrowid,
                       total_usd=round(datos["cantidad"] * fila["precio_usd"], 2)), 201

    @app.post("/api/cuenta-bancaria/solicitud")
    @requiere_token("distribuidor")
    def solicitar_cambio_cuenta():
        """Respuesta al fraude del caso (correo falso con 'cambio de cuenta')."""
        datos = validar(leer_json(), ESQUEMA_CLABE)
        if not clabe_valida(datos["clabe"]):
            raise ErrorValidacion("CLABE inválida (dígito de control incorrecto)")
        mascara = "**** " + datos["clabe"][-4:]
        cur = g.con.execute(
            "INSERT INTO solicitudes_cuenta (distribuidor_id, clabe_mascara, banco, estado, solicitado_por)"
            " VALUES (?,?,?,?,?)",
            (g.usuario["dist"], mascara, datos["banco"], "PENDIENTE_VERIFICACION", g.usuario["sub"]),
        )
        g.con.commit()
        bitacora.evento("ALERTA_CAMBIO_CUENTA_BANCARIA", logging.WARNING,
                        usuario=g.usuario["sub"], solicitud=cur.lastrowid, clabe=mascara)
        return jsonify(
            solicitud_id=cur.lastrowid, estado="PENDIENTE_VERIFICACION",
            mensaje="El cambio NO se aplica automáticamente. Se confirmará por llamada al "
                    "teléfono registrado previamente y requiere aprobación con 2FA.",
        ), 202

    @app.post("/api/admin/solicitudes/<int:sol_id>/aprobar")
    @requiere_token("admin")
    def aprobar_solicitud(sol_id: int):
        datos = validar(leer_json(), ESQUEMA_OTP)
        secreto = g.con.execute(
            "SELECT totp_secret FROM usuarios WHERE usuario = ?", (g.usuario["sub"],)
        ).fetchone()["totp_secret"]
        # Re-autenticación (step-up): el admin debe dar un código 2FA nuevo.
        if not secreto or not verificar_totp(secreto, datos["otp"]):
            bitacora.evento("APROBACION_RECHAZADA", logging.WARNING, usuario=g.usuario["sub"], motivo="2FA")
            return jsonify(error="Código de verificación inválido"), 401
        sol = g.con.execute("SELECT * FROM solicitudes_cuenta WHERE id = ?", (sol_id,)).fetchone()
        if sol is None or sol["estado"] != "PENDIENTE_VERIFICACION":
            return jsonify(error="Solicitud no encontrada o ya procesada"), 404
        g.con.execute("UPDATE solicitudes_cuenta SET estado = 'APROBADA', aprobado_por = ? WHERE id = ?",
                      (g.usuario["sub"], sol_id))
        g.con.execute("UPDATE distribuidores SET clabe_mascara = ? WHERE id = ?",
                      (sol["clabe_mascara"], sol["distribuidor_id"]))
        g.con.commit()
        bitacora.evento("CAMBIO_CUENTA_APROBADO", logging.WARNING, usuario=g.usuario["sub"], solicitud=sol_id)
        return jsonify(estado="APROBADA")

    return app


if __name__ == "__main__":
    import os
    # debug=False siempre: el modo debug expone una consola de ejecución remota.
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"),
                     port=int(os.environ.get("PORT", "5000")), debug=False)
