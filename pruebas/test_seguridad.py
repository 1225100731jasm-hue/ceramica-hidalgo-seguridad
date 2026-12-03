"""
Pruebas automáticas de los controles de seguridad (pytest).

Usan secretos generados al vuelo y una BD temporal: no tocan el .env real.
Ejecutar desde la raíz del proyecto:   python -m pytest -v pruebas/
"""
import base64
import json
import os
import secrets
import sys
import time
import uuid

import jwt
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "app"))

TOTP = base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")
CLAVES = {
    "JWT_SECRET": secrets.token_urlsafe(48),
    "SEED_ADMIN_PASSWORD": secrets.token_urlsafe(16),
    "SEED_DIST_MTY_PASSWORD": secrets.token_urlsafe(16),
    "SEED_DIST_TEXAS_PASSWORD": secrets.token_urlsafe(16),
    "ADMIN_TOTP_SECRET": TOTP,
}


@pytest.fixture()
def cliente(tmp_path, monkeypatch):
    for k, v in CLAVES.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.setenv("LOG_PATH", str(tmp_path / "seg.log"))
    from portal.app import create_app
    app = create_app()
    app.config["RUTA_LOG_PRUEBA"] = str(tmp_path / "seg.log")
    return app.test_client()


def login(c, usuario="dist_monterrey", password=None, **extra):
    pw = password or CLAVES["SEED_DIST_MTY_PASSWORD"]
    return c.post("/api/login", json={"usuario": usuario, "password": pw, **extra})


def token(c):
    return {"Authorization": "Bearer " + login(c).get_json()["token"]}


def cab(t, rid=None, ts=None):
    return {**t, "X-Request-Id": rid or str(uuid.uuid4()), "X-Timestamp": str(ts or int(time.time()))}


# ---------------------------------------------------- Secretos / configuración
def test_no_arranca_sin_secreto(monkeypatch):
    from portal.config import ErrorConfiguracion, cargar_config   # importar antes (carga .env)
    monkeypatch.delenv("JWT_SECRET", raising=False)
    with pytest.raises(ErrorConfiguracion):
        cargar_config()


def test_no_arranca_con_secreto_debil(monkeypatch):
    from portal.config import ErrorConfiguracion, cargar_config
    monkeypatch.setenv("JWT_SECRET", "corto")
    with pytest.raises(ErrorConfiguracion):
        cargar_config()


# ---------------------------------------------------- Autenticación
def test_login_correcto_entrega_token(cliente):
    r = login(cliente)
    assert r.status_code == 200 and "token" in r.get_json()


def test_mismo_mensaje_exista_o_no_el_usuario(cliente):
    a = login(cliente, "no_existe", "x").get_json()["error"]
    b = login(cliente, "dist_monterrey", "x").get_json()["error"]
    assert a == b == "Credenciales inválidas"


def test_bloqueo_tras_5_fallos(cliente):
    for _ in range(5):
        assert login(cliente, "dist_texas", "mala").status_code == 401
    # Ni con la contraseña correcta entra mientras dure el bloqueo
    r = login(cliente, "dist_texas", CLAVES["SEED_DIST_TEXAS_PASSWORD"])
    assert r.status_code == 429


def test_admin_requiere_2fa(cliente):
    assert login(cliente, "admin_ti", CLAVES["SEED_ADMIN_PASSWORD"]).status_code == 401
    from portal.autenticacion import totp
    r = login(cliente, "admin_ti", CLAVES["SEED_ADMIN_PASSWORD"], otp=totp(TOTP))
    assert r.status_code == 200


@pytest.mark.parametrize("alterar", ["none", "otra_clave", "expirado"])
def test_tokens_falsos_rechazados(cliente, alterar):
    ahora = int(time.time())
    carga = {"sub": "x", "rol": "admin", "dist": 1, "iat": ahora, "exp": ahora + 600, "jti": "1",
             "iss": "ceramica-hidalgo-portal", "aud": "portal-distribuidores"}
    if alterar == "none":
        enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")
        t = enc({"alg": "none"}) + "." + enc(carga) + "."
    elif alterar == "otra_clave":
        t = jwt.encode(carga, "x" * 40, algorithm="HS256")
    else:
        carga.update(iat=ahora - 3600, exp=ahora - 60)
        t = jwt.encode(carga, CLAVES["JWT_SECRET"], algorithm="HS256")
    r = cliente.get("/api/precios?distribuidor_id=1", headers={"Authorization": f"Bearer {t}"})
    assert r.status_code == 401


def test_logout_revoca_token(cliente):
    t = token(cliente)
    assert cliente.post("/api/logout", headers=t).status_code == 200
    assert cliente.get("/api/precios", headers=t).status_code == 401


# ---------------------------------------------------- Validación / inyección
def test_inyeccion_sql_en_busqueda(cliente):
    r = cliente.get("/api/productos", query_string={"buscar": "x' UNION SELECT 1,2,3--"}, headers=token(cliente))
    assert r.status_code == 400 and "scrypt" not in r.get_data(as_text=True)


def test_busqueda_valida(cliente):
    r = cliente.get("/api/productos", query_string={"buscar": "talavera"}, headers=token(cliente))
    assert r.status_code == 200 and len(r.get_json()["productos"]) == 2


@pytest.mark.parametrize("cuerpo", [
    {"sku": "TAL-001", "cantidad": -5},
    {"sku": "TAL-001", "cantidad": "10"},
    {"sku": "TAL-001", "cantidad": True},
    {"sku": "TAL-001", "cantidad": 10 ** 9},
    {"sku": "TAL-001", "cantidad": 1, "precio": 0.01},
    {"sku": "TAL-001", "cantidad": 1, "comentario": "<script>"},
    {"sku": "tal-001' OR 1=1", "cantidad": 1},
    [1, 2, 3],
])
def test_pedidos_malformados(cliente, cuerpo):
    assert cliente.post("/api/pedidos", json=cuerpo, headers=cab(token(cliente))).status_code == 400


def test_cuerpo_gigante(cliente):
    r = cliente.post("/api/pedidos", json={"sku": "TAL-001", "cantidad": 1, "comentario": "a" * 50000},
                     headers=cab(token(cliente)))
    assert r.status_code == 413


def test_pedido_valido_usa_precio_de_bd(cliente):
    r = cliente.post("/api/pedidos", json={"sku": "TAL-001", "cantidad": 10}, headers=cab(token(cliente)))
    assert r.status_code == 201 and r.get_json()["total_usd"] == 210.0   # 21.00 x 10 (lista de Monterrey)


# ---------------------------------------------------- Replay / IDOR / CLABE
def test_replay_bloqueado(cliente):
    t, rid = token(cliente), str(uuid.uuid4())
    cuerpo = {"sku": "GRE-001", "cantidad": 2}
    assert cliente.post("/api/pedidos", json=cuerpo, headers=cab(t, rid)).status_code == 201
    assert cliente.post("/api/pedidos", json=cuerpo, headers=cab(t, rid)).status_code == 409


def test_marca_de_tiempo_vieja(cliente):
    r = cliente.post("/api/pedidos", json={"sku": "GRE-001", "cantidad": 2},
                     headers=cab(token(cliente), ts=int(time.time()) - 3600))
    assert r.status_code == 400


def test_idor_precios_de_otro_distribuidor(cliente):
    t = token(cliente)
    assert cliente.get("/api/precios?distribuidor_id=1", headers=t).status_code == 403
    propio = cliente.get("/api/precios", headers=t).get_json()
    assert propio["distribuidor_id"] == 2


def test_clabe_invalida_y_valida(cliente):
    t = token(cliente)
    assert cliente.post("/api/cuenta-bancaria/solicitud", json={"clabe": "012180001234567890", "banco": "BBVA"},
                        headers=t).status_code == 400
    r = cliente.post("/api/cuenta-bancaria/solicitud", json={"clabe": "032180000118359719", "banco": "Banco Ejemplo"},
                     headers=t)
    assert r.status_code == 202 and r.get_json()["estado"] == "PENDIENTE_VERIFICACION"


def test_distribuidor_no_puede_aprobar(cliente):
    assert cliente.post("/api/admin/solicitudes/1/aprobar", json={"otp": "123456"},
                        headers=token(cliente)).status_code == 403


# ---------------------------------------------------- Bitácora
def test_bitacora_sin_inyeccion_de_lineas_ni_contrasenas(cliente):
    login(cliente, "dist_monterrey", "secreto\nFALSO LOGIN_OK")
    ruta = cliente.application.config["RUTA_LOG_PRUEBA"]
    with open(ruta, encoding="utf-8") as f:
        lineas = f.read().splitlines()
    assert all(json.loads(l) for l in lineas)                 # cada línea es JSON válido
    assert not any("secreto" in l for l in lineas)            # la contraseña nunca se registra
    assert any('"LOGIN_FALLIDO"' in l for l in lineas)


def test_cabeceras_de_seguridad(cliente):
    r = cliente.get("/api/salud")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["X-Frame-Options"] == "DENY"
