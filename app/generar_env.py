"""
Genera el archivo .env de LABORATORIO con secretos aleatorios.

- JWT_SECRET: 64 caracteres aleatorios (secrets.token_urlsafe).
- Contraseñas fuertes aleatorias para admin_ti y dist_monterrey.
- Secreto TOTP (base32) para el 2FA del administrador.
- dist_texas recibe A PROPÓSITO una contraseña débil tomada del diccionario
  (posición 15 en adelante) para poder demostrar el ataque de fuerza bruta.

El .env está en .gitignore: nunca se sube al repositorio.
Uso:  python generar_env.py   (desde la carpeta app/)
"""
import base64
import os
import secrets
import sys

RUTA_ENV = ".env"
RUTA_DICC = os.path.join("..", "pruebas", "diccionario.txt")

if os.path.exists(RUTA_ENV) and "--forzar" not in sys.argv:
    sys.exit(".env ya existe. Usa --forzar para regenerarlo (y borra la carpeta datos/).")

with open(RUTA_DICC, encoding="utf-8") as f:
    palabras = [p.strip() for p in f if p.strip()]
debil = secrets.choice(palabras[15:])

lineas = [
    "# Generado por generar_env.py - NO SUBIR AL REPOSITORIO",
    f"JWT_SECRET={secrets.token_urlsafe(48)}",
    f"SEED_ADMIN_PASSWORD={secrets.token_urlsafe(18)}",
    f"SEED_DIST_MTY_PASSWORD={secrets.token_urlsafe(18)}",
    f"SEED_DIST_TEXAS_PASSWORD={debil}",
    f"ADMIN_TOTP_SECRET={base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')}",
    "DB_PATH=datos/portal_seguro.db",
    "VULN_DB_PATH=datos/portal_vulnerable.db",
    "LOG_PATH=logs/seguridad.log",
]
with open(RUTA_ENV, "w", encoding="utf-8") as f:
    f.write("\n".join(lineas) + "\n")
try:
    os.chmod(RUTA_ENV, 0o600)   # solo el dueño puede leerlo
except OSError:
    pass
print("Listo: .env creado con secretos aleatorios (permisos 600).")
print("Para ver el código 2FA del admin:  python ../scripts/codigo_2fa.py")
