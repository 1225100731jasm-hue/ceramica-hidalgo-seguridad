"""
Pruebas de ENTRADAS ILEGÍTIMAS contra el portal de distribuidores.

>>> Úsalo SOLO contra la aplicación propia del equipo en el laboratorio
>>> (127.0.0.1). Atacar sistemas ajenos es ilegal.

Ejecuta la misma batería contra la versión vulnerable y la segura, y genera
un reporte de evidencia en evidencia/ (Markdown + JSON).

Categorías:
  A. Inyección SQL            D. Manipulación de tokens
  B. Fuerza bruta             E. Repetición de peticiones (replay)
  C. Datos malformados        F. Acceso a datos ajenos (IDOR)
                              G. Fraude de cambio de cuenta bancaria

Uso (desde la raíz del proyecto, con los servidores corriendo):
  python pruebas/ataques.py --objetivo vulnerable
  python pruebas/ataques.py --objetivo seguro --log app/logs/seguridad.log
"""
import argparse
import base64
import datetime as dt
import json
import os
import time
import uuid

import jwt
import requests
from dotenv import load_dotenv

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(RAIZ, "app", ".env"))

URLS = {"seguro": "http://127.0.0.1:5000", "vulnerable": "http://127.0.0.1:5001"}
BLOQUEOS = {400, 401, 403, 404, 409, 413, 415, 429}
resultados = []


def registrar(cat, nombre, payload, resp, vulnerable, detalle):
    estado = resp.status_code if resp is not None else "-"
    resultados.append({
        "categoria": cat, "ataque": nombre, "payload": str(payload)[:90],
        "http": estado, "resultado": "VULNERABLE" if vulnerable else "BLOQUEADO",
        "detalle": detalle,
    })
    marca = "[!] VULNERABLE" if vulnerable else "[+] BLOQUEADO "
    print(f"{marca} {cat:<20} {nombre:<45} HTTP {estado}")


def b64url(d: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")


def cab_pedido(token=None, rid=None, ts=None):
    h = {"X-Request-Id": rid or str(uuid.uuid4()), "X-Timestamp": str(ts or int(time.time()))}
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--objetivo", choices=URLS, required=True)
    ap.add_argument("--url")
    ap.add_argument("--log", help="ruta de la bitácora para anexar al reporte")
    a = ap.parse_args()
    base = a.url or URLS[a.objetivo]
    if not any(h in base for h in ("127.0.0.1", "localhost")):
        raise SystemExit("Por seguridad este script solo ataca 127.0.0.1 / localhost.")
    s = requests.Session()

    # --- Sesión legítima de un distribuidor (Monterrey) para pruebas autenticadas
    r = s.post(f"{base}/api/login", json={"usuario": "dist_monterrey",
                                          "password": os.environ["SEED_DIST_MTY_PASSWORD"]})
    token = r.json().get("token") if r.ok else None
    auth = {"Authorization": f"Bearer {token}"} if token else {}
    print(f"Sesión legítima dist_monterrey: HTTP {r.status_code}\n")

    # ================= A. INYECCIÓN SQL
    p = "x' UNION SELECT usuario, password_hash, rol FROM usuarios--"
    r = s.get(f"{base}/api/productos", params={"buscar": p}, headers=auth)
    fuga = "scrypt:" in r.text or "pbkdf2:" in r.text
    registrar("A. Inyección SQL", "UNION en búsqueda -> robar hashes", p, r, fuga,
              "Se filtraron usuarios y hashes de contraseña" if fuga else "Entrada rechazada por validación")

    p = "1 OR 1=1"
    r = s.get(f"{base}/api/precios", params={"distribuidor_id": p}, headers=auth)
    ids = {x.get("distribuidor_id") for x in r.json().get("precios", [])} if r.ok else set()
    registrar("A. Inyección SQL", "OR 1=1 en precios -> todas las listas", p, r, len(ids) > 1,
              f"Se obtuvieron precios de {len(ids)} distribuidores" if len(ids) > 1 else "Parámetro no numérico rechazado")

    p = "admin_ti' --"
    r = s.post(f"{base}/api/login", json={"usuario": p, "password": "x"})
    registrar("A. Inyección SQL", "Comentario SQL en usuario de login", p, r, r.status_code not in BLOQUEOS,
              "Login aceptó la inyección" if r.status_code not in BLOQUEOS else r.json().get("error", ""))

    # ================= C. DATOS MALFORMADOS
    sku = "TAL-001"
    casos = [
        ("Cantidad negativa", {"sku": sku, "cantidad": -50}),
        ("Cantidad como texto", {"sku": sku, "cantidad": "abc"}),
        ("Cantidad absurda (10^12)", {"sku": sku, "cantidad": 10 ** 12}),
        ("Precio manipulado (campo extra)", {"sku": sku, "cantidad": 100, "precio": 0.01}),
        ("XSS en comentario", {"sku": sku, "cantidad": 1, "comentario": "<script>alert(1)</script>"}),
        ("SQL en SKU", {"sku": "TAL-001'; DROP TABLE pedidos;--", "cantidad": 1}),
    ]
    for nombre, cuerpo in casos:
        r = s.post(f"{base}/api/pedidos", json=cuerpo, headers=cab_pedido(token))
        vuln = r.status_code not in BLOQUEOS
        det = ("Aceptado o provocó error interno (sin validación)" if vuln
               else r.json().get("error", ""))
        registrar("C. Datos malformados", nombre, cuerpo, r, vuln, det)

    r = s.post(f"{base}/api/pedidos", data="{sku: TAL-001, cantidad:", headers={
        **cab_pedido(token), "Content-Type": "application/json"})
    registrar("C. Datos malformados", "JSON mal formado", "{sku: TAL-001, cantidad:", r,
              r.status_code not in BLOQUEOS, "Error interno" if r.status_code >= 500 else "Rechazado")

    r = s.post(f"{base}/api/pedidos", json={"sku": sku, "cantidad": 1, "comentario": "A" * 100_000},
               headers=cab_pedido(token))
    registrar("C. Datos malformados", "Cuerpo de 100 KB", "comentario de 100,000 caracteres", r,
              r.status_code not in BLOQUEOS, "Aceptado" if r.status_code not in BLOQUEOS else "Rechazado (límite 16 KB)")

    # ================= D. TOKENS
    r = s.get(f"{base}/api/precios", params={"distribuidor_id": "2"})
    registrar("D. Tokens", "Petición sin token", "(sin Authorization)", r, r.status_code == 200,
              "Datos entregados sin autenticación" if r.status_code == 200 else "401 No autorizado")

    ahora = int(time.time())
    carga = {"sub": "dist_monterrey", "rol": "admin", "dist": 1, "iat": ahora, "exp": ahora + 600,
             "jti": uuid.uuid4().hex, "iss": "ceramica-hidalgo-portal", "aud": "portal-distribuidores"}
    falsos = {
        "Token alg=none (sin firma)": b64url({"alg": "none", "typ": "JWT"}) + "." + b64url(carga) + ".",
        "Token firmado con clave del atacante": jwt.encode(carga, "clave-adivinada-por-el-atacante-0000000", algorithm="HS256"),
    }
    if token and token.count(".") == 2:
        h, _, firma = token.split(".")
        falsos["Token alterado (rol=admin)"] = f"{h}.{b64url(carga)}.{firma}"
        vencido = dict(carga, rol="distribuidor", dist=2, iat=ahora - 3600, exp=ahora - 1800)
        falsos["Token expirado (robado hace 1 h)"] = jwt.encode(vencido, os.environ["JWT_SECRET"], algorithm="HS256")
    for nombre, t in falsos.items():
        r = s.get(f"{base}/api/precios", params={"distribuidor_id": "1"}, headers={"Authorization": f"Bearer {t}"})
        registrar("D. Tokens", nombre, t[:40] + "...", r, r.status_code == 200,
                  "Aceptado" if r.status_code == 200 else "Firma/vigencia verificada: rechazado")

    # ================= E. REPLAY
    rid, ts = str(uuid.uuid4()), int(time.time())
    cuerpo = {"sku": "GRE-001", "cantidad": 10}
    r1 = s.post(f"{base}/api/pedidos", json=cuerpo, headers=cab_pedido(token, rid, ts))
    r2 = s.post(f"{base}/api/pedidos", json=cuerpo, headers=cab_pedido(token, rid, ts))
    dup = r1.status_code == 201 and r2.status_code == 201
    registrar("E. Replay", "Reenvío del mismo pedido (mismo X-Request-Id)", f"X-Request-Id={rid[:8]}...", r2, dup,
              "Se crearon 2 pedidos idénticos" if dup else f"1er envío HTTP {r1.status_code}, repetición HTTP {r2.status_code}")

    r = s.post(f"{base}/api/pedidos", json=cuerpo, headers=cab_pedido(token, ts=int(time.time()) - 3600))
    registrar("E. Replay", "Pedido capturado hace 1 hora", "X-Timestamp = ahora - 3600", r,
              r.status_code == 201, "Aceptado" if r.status_code == 201 else "Fuera de ventana de 5 min")

    # ================= F. IDOR
    r = s.get(f"{base}/api/precios", params={"distribuidor_id": "1"}, headers=auth)
    vuln = r.status_code == 200
    registrar("F. Acceso ajeno (IDOR)", "Monterrey pide precios de Texas", "distribuidor_id=1", r, vuln,
              "Vio la lista de precios de otro cliente" if vuln else "403: solo puede ver su propia lista")

    # ================= G. FRAUDE DE CUENTA (correo falso del caso)
    clabe_falsa = "012180001234567890"
    if a.objetivo == "vulnerable":
        r = s.put(f"{base}/api/cuenta-bancaria", json={"clabe": clabe_falsa})
        vuln = r.status_code == 200
        det = "La CLABE se cambió al instante" if vuln else "Rechazado"
    else:
        r = s.post(f"{base}/api/cuenta-bancaria/solicitud", json={"clabe": clabe_falsa, "banco": "Banco X"}, headers=auth)
        vuln = r.status_code == 200
        det = r.json().get("error") or r.json().get("estado")
    registrar("G. Fraude de cuenta", "Cambio de CLABE con dígito de control falso", clabe_falsa, r, vuln, det)

    # ================= B. FUERZA BRUTA (al final para no bloquear la IP antes de tiempo)
    with open(os.path.join(RAIZ, "pruebas", "diccionario.txt"), encoding="utf-8") as f:
        palabras = [x.strip() for x in f if x.strip()]
    encontrado, intentos, ultimo, codigos = None, 0, None, {}
    for pw in palabras:
        intentos += 1
        ultimo = s.post(f"{base}/api/login", json={"usuario": "dist_texas", "password": pw})
        codigos[ultimo.status_code] = codigos.get(ultimo.status_code, 0) + 1
        if ultimo.status_code == 200:
            encontrado = pw
            break
    det = (f"Contraseña descubierta en el intento {intentos} ({encontrado[:2]}{'*' * (len(encontrado) - 2)})"
           if encontrado else f"{intentos} intentos, ninguno exitoso. Respuestas: {codigos}")
    registrar("B. Fuerza bruta", f"Diccionario de {len(palabras)} contraseñas a dist_texas", "diccionario.txt",
              ultimo, encontrado is not None, det)

    r1 = s.post(f"{base}/api/login", json={"usuario": "usuario_inexistente", "password": "x"})
    r2 = s.post(f"{base}/api/login", json={"usuario": "dist_monterrey", "password": "x"})
    distintos = r1.json().get("error") != r2.json().get("error")
    registrar("B. Fuerza bruta", "Enumeración de usuarios por mensaje", "usuario_inexistente vs dist_monterrey", r1,
              distintos, f"'{r1.json().get('error')}' vs '{r2.json().get('error')}'")

    escribir_reporte(a.objetivo, base, a.log)


def escribir_reporte(objetivo, base, ruta_log):
    os.makedirs(os.path.join(RAIZ, "evidencia"), exist_ok=True)
    vul = sum(r["resultado"] == "VULNERABLE" for r in resultados)
    fecha = dt.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    md = [f"# Evidencia de pruebas de entradas ilegítimas — versión {objetivo.upper()}", "",
          f"- Fecha: {fecha}", f"- Objetivo: `{base}` (laboratorio local)",
          f"- Ataques ejecutados: **{len(resultados)}** — vulnerables: **{vul}** — bloqueados: **{len(resultados) - vul}**", "",
          "| # | Categoría | Ataque | Payload | HTTP | Resultado | Detalle |",
          "|---|---|---|---|---|---|---|"]
    for i, r in enumerate(resultados, 1):
        pay = r["payload"].replace("|", "\\|").replace("<", "&lt;")
        det = str(r["detalle"]).replace("|", "\\|").replace("<", "&lt;")
        md.append(f"| {i} | {r['categoria']} | {r['ataque']} | `{pay}` | {r['http']} | **{r['resultado']}** | {det} |")
    if ruta_log and os.path.exists(ruta_log):
        with open(ruta_log, encoding="utf-8") as f:
            ultimas = f.readlines()[-40:]
        md += ["", "## Extracto de la bitácora de seguridad (últimas 40 líneas)", "", "```json", *[l.rstrip() for l in ultimas], "```"]
    with open(os.path.join(RAIZ, "evidencia", f"reporte_{objetivo}.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(md) + "\n")
    with open(os.path.join(RAIZ, "evidencia", f"reporte_{objetivo}.json"), "w", encoding="utf-8") as f:
        json.dump(resultados, f, ensure_ascii=False, indent=2)
    print(f"\nTotal: {len(resultados)} | Vulnerables: {vul} | Bloqueados: {len(resultados) - vul}")
    print(f"Reporte: evidencia/reporte_{objetivo}.md")


if __name__ == "__main__":
    main()
