# Cerámica Hidalgo: aseguramiento de TI y de planta

Proyecto de la Unidad V (Seguridad en la programación de redes), Caso 5.

## Contenido del repositorio

```
├── docs/
│   ├── PROYECTO.md              ← Documento completo: fases 1 a 5, plan de incidentes y guion de defensa
│   └── img/                     ← Diagramas (red segmentada y arquitectura sitio/nube)
├── red/
│   ├── GUIA_PACKET_TRACER.md    ← Cómo armar la topología y las 19 pruebas de conectividad
│   └── packet_tracer/           ← Configuración lista para pegar: R1, SW-OFICINA, SW-PLANTA, ISP
├── app/
│   ├── portal/                  ← API SEGURA (Flask): validación, JWT, secretos, bitácora, etc.
│   ├── app_vulnerable.py        ← Versión vulnerable A PROPÓSITO (solo laboratorio)
│   ├── generar_env.py           ← Crea el .env con secretos aleatorios
│   ├── .env.example             ← Plantilla sin valores
│   ├── Dockerfile / docker-compose.yml
│   └── requirements.txt
├── pruebas/
│   ├── ataques.py               ← 22 ataques: inyección, fuerza bruta, datos malformados, tokens, replay, IDOR, fraude
│   ├── test_seguridad.py        ← 29 pruebas automáticas (pytest)
│   └── diccionario.txt          ← Diccionario para la prueba de fuerza bruta
├── scripts/
│   ├── codigo_2fa.py            ← Muestra el código 2FA del admin (solo demo)
│   └── verificar_respaldo.py    ← Prueba de restauración y detección de ransomware
└── evidencia/                   ← Reportes generados en las pruebas (antes y después)
```

## Requisitos

- Python 3.10 o superior
- Para la red: Cisco Packet Tracer 8.x
- Opcional: Docker

## Instalación (una sola vez)

```bash
cd app
python -m venv venv
# Windows:  venv\Scripts\activate      Linux/Mac:  source venv/bin/activate
pip install -r requirements.txt
python generar_env.py            # crea app/.env con secretos aleatorios
```

## Demostración en vivo (3 terminales)

**Terminal 1: API segura (puerto 5000)**
```bash
cd app
python -m portal.app
```

**Terminal 2: API vulnerable (puerto 5001)**
```bash
cd app
python app_vulnerable.py
```

**Terminal 3: ataques (desde la raíz del proyecto)**
```bash
python pruebas/ataques.py --objetivo vulnerable
python pruebas/ataques.py --objetivo seguro --log app/logs/seguridad.log
```

Resultado esperado: la versión vulnerable cae en ~18 de 20 ataques y la segura bloquea 22 de 22. Los reportes quedan en `evidencia/`.

> Si repites los ataques contra la versión segura antes de 15 minutos, la IP y la cuenta `dist_texas` siguen bloqueadas (es correcto, es el control funcionando). Para empezar de cero: detén los servidores, borra `app/datos/` y `app/logs/`, y vuelve a arrancarlos.

**Pruebas automáticas**
```bash
python -m pytest -v pruebas/
```

## Probar a mano (curl o Postman)

```bash
# 1. Iniciar sesión (la contraseña de dist_monterrey está en app/.env → SEED_DIST_MTY_PASSWORD)
curl -X POST http://127.0.0.1:5000/api/login -H "Content-Type: application/json" \
     -d "{\"usuario\":\"dist_monterrey\",\"password\":\"<PEGA_AQUI>\"}"

# 2. Ver su lista de precios
curl http://127.0.0.1:5000/api/precios -H "Authorization: Bearer <TOKEN>"

# 3. Intentar ver la de otro distribuidor → 403
curl "http://127.0.0.1:5000/api/precios?distribuidor_id=1" -H "Authorization: Bearer <TOKEN>"

# 4. Inyección SQL → 400
curl "http://127.0.0.1:5000/api/productos?buscar=x'%20UNION%20SELECT%201,2,3--" -H "Authorization: Bearer <TOKEN>"
```

Login del administrador (requiere 2FA): `python scripts/codigo_2fa.py` muestra el código vigente y se envía como `"otp":"123456"` junto con usuario y contraseña.

## Endpoints

| Método | Ruta | Acceso | Descripción |
|---|---|---|---|
| GET | `/api/salud` | Público | Estado |
| POST | `/api/login` | Público | Devuelve token JWT (admin requiere `otp`) |
| POST | `/api/logout` | Token | Revoca el token |
| GET | `/api/productos?buscar=` | Token | Catálogo |
| GET | `/api/precios` | Distribuidor / admin | Solo la lista propia |
| POST | `/api/pedidos` | Distribuidor | Requiere `X-Request-Id` y `X-Timestamp` |
| POST | `/api/cuenta-bancaria/solicitud` | Distribuidor | Queda pendiente de verificación |
| POST | `/api/admin/solicitudes/<id>/aprobar` | Admin + 2FA | Aprueba un cambio de CLABE |

## Reglas que cumple el proyecto

- Ningún archivo contiene contraseñas, tokens ni claves en texto plano (se generan en `.env`, ignorado por git; las configuraciones de red usan `<CAMBIAR_...>`).
- Los ataques solo se ejecutan contra `127.0.0.1` (el script lo impone).
- Las fuentes y herramientas están citadas al final de `docs/PROYECTO.md`.
