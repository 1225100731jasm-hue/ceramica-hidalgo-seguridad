"""
Muestra el código 2FA (TOTP) vigente del administrador de LABORATORIO.
En producción esto lo hace la app autenticadora del celular (Google/Microsoft
Authenticator); este script solo existe para la demostración en clase.

Uso (desde la raíz):  python scripts/codigo_2fa.py
"""
import os
import sys
import time

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(RAIZ, "app"))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(os.path.join(RAIZ, "app", ".env"))
from portal.autenticacion import totp  # noqa: E402

secreto = os.environ.get("ADMIN_TOTP_SECRET")
if not secreto:
    sys.exit("No hay ADMIN_TOTP_SECRET. Ejecuta app/generar_env.py")
print(f"Código 2FA: {totp(secreto)}  (válido ~{30 - int(time.time()) % 30} s)")
