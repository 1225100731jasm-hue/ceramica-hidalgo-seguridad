"""
!!! VERSIÓN VULNERABLE A PROPÓSITO - SOLO PARA LABORATORIO !!!

Reproduce los errores típicos del portal actual de Cerámica Hidalgo para
demostrar los ataques ANTES de aplicar los controles. Nunca exponerla fuera
de 127.0.0.1 ni usarla con datos reales.

Fallas intencionales:
  V1. SQL armado concatenando texto (inyección SQL) en búsqueda y precios.
  V2. Login sin límite de intentos y con mensajes que revelan si el usuario existe.
  V3. Cualquiera ve los precios de cualquier distribuidor (sin token, IDOR).
  V4. Pedidos sin validación: acepta cantidades negativas, texto, campos extra
      (incluso el precio que mande el cliente) y peticiones repetidas.
  V5. El cambio de CLABE se aplica de inmediato, sin verificación.

Aun siendo vulnerable, NO contiene secretos en el código: las contraseñas
de laboratorio se leen del .env (regla del proyecto).
"""
import os

from dotenv import load_dotenv
from flask import Flask, jsonify, request
from werkzeug.security import check_password_hash

from portal import db

load_dotenv()
app = Flask(__name__)
RUTA_BD = os.environ.get("VULN_DB_PATH", "datos/portal_vulnerable.db")
db.inicializar(RUTA_BD)


def bd():
    return db.conectar(RUTA_BD)


@app.post("/api/login")
def login():
    datos = request.get_json(force=True)
    con = bd()
    fila = con.execute(f"SELECT * FROM usuarios WHERE usuario = '{datos['usuario']}'").fetchone()  # V1
    if fila is None:
        return jsonify(error="El usuario no existe"), 401                      # V2 revela usuarios
    if not check_password_hash(fila["password_hash"], datos["password"]):
        return jsonify(error="Contraseña incorrecta"), 401                     # V2 sin bloqueo
    return jsonify(token="sesion-" + fila["usuario"], mensaje="Bienvenido")


@app.get("/api/productos")
def productos():
    texto = request.args.get("buscar", "")
    sql = f"SELECT sku, nombre, linea FROM productos WHERE nombre LIKE '%{texto}%'"  # V1
    filas = bd().execute(sql).fetchall()
    return jsonify(productos=[dict(f) for f in filas])


@app.get("/api/precios")
def precios():
    dist = request.args.get("distribuidor_id", "1")
    sql = f"SELECT distribuidor_id, sku, precio_usd FROM precios WHERE distribuidor_id = {dist}"  # V1 + V3
    filas = bd().execute(sql).fetchall()
    return jsonify(precios=[dict(f) for f in filas])


@app.post("/api/pedidos")
def pedidos():
    datos = request.get_json(force=True)                                       # V4
    con = bd()
    precio = datos.get("precio")
    if precio is None:
        fila = con.execute(f"SELECT precio_usd FROM precios WHERE sku = '{datos.get('sku')}'").fetchone()
        precio = fila["precio_usd"] if fila else 0
    cantidad = datos.get("cantidad")
    total = cantidad * precio
    cur = con.execute(
        "INSERT INTO pedidos (distribuidor_id, sku, cantidad, precio_unitario, comentario) "
        f"VALUES (1, '{datos.get('sku')}', '{cantidad}', '{precio}', '{datos.get('comentario', '')}')"
    )
    con.commit()
    return jsonify(pedido_id=cur.lastrowid, total_usd=total), 201


@app.put("/api/cuenta-bancaria")
def cambiar_cuenta():
    datos = request.get_json(force=True)                                       # V5
    con = bd()
    con.execute(f"UPDATE distribuidores SET clabe_mascara = '{datos.get('clabe')}' WHERE id = 1")
    con.commit()
    return jsonify(mensaje="Cuenta actualizada")


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=int(os.environ.get("VULN_PORT", "5001")), debug=False)
