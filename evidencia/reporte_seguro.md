# Evidencia de pruebas de entradas ilegítimas — versión SEGURO

- Fecha: 2026-12-02 19:51:50
- Objetivo: `http://127.0.0.1:5000` (laboratorio local)
- Ataques ejecutados: **22** — vulnerables: **0** — bloqueados: **22**

| # | Categoría | Ataque | Payload | HTTP | Resultado | Detalle |
|---|---|---|---|---|---|---|
| 1 | A. Inyección SQL | UNION en búsqueda -> robar hashes | `x' UNION SELECT usuario, password_hash, rol FROM usuarios--` | 400 | **BLOQUEADO** | Entrada rechazada por validación |
| 2 | A. Inyección SQL | OR 1=1 en precios -> todas las listas | `1 OR 1=1` | 400 | **BLOQUEADO** | Parámetro no numérico rechazado |
| 3 | A. Inyección SQL | Comentario SQL en usuario de login | `admin_ti' --` | 400 | **BLOQUEADO** | 'usuario' contiene caracteres no permitidos |
| 4 | C. Datos malformados | Cantidad negativa | `{'sku': 'TAL-001', 'cantidad': -50}` | 400 | **BLOQUEADO** | 'cantidad' fuera de rango (1 a 5000) |
| 5 | C. Datos malformados | Cantidad como texto | `{'sku': 'TAL-001', 'cantidad': 'abc'}` | 400 | **BLOQUEADO** | 'cantidad' debe ser un número entero |
| 6 | C. Datos malformados | Cantidad absurda (10^12) | `{'sku': 'TAL-001', 'cantidad': 1000000000000}` | 400 | **BLOQUEADO** | 'cantidad' fuera de rango (1 a 5000) |
| 7 | C. Datos malformados | Precio manipulado (campo extra) | `{'sku': 'TAL-001', 'cantidad': 100, 'precio': 0.01}` | 400 | **BLOQUEADO** | La petición contiene campos no permitidos |
| 8 | C. Datos malformados | XSS en comentario | `{'sku': 'TAL-001', 'cantidad': 1, 'comentario': '&lt;script>alert(1)&lt;/script>'}` | 400 | **BLOQUEADO** | 'comentario' contiene caracteres no permitidos |
| 9 | C. Datos malformados | SQL en SKU | `{'sku': "TAL-001'; DROP TABLE pedidos;--", 'cantidad': 1}` | 400 | **BLOQUEADO** | 'sku' tiene una longitud no permitida |
| 10 | C. Datos malformados | JSON mal formado | `{sku: TAL-001, cantidad:` | 400 | **BLOQUEADO** | Rechazado |
| 11 | C. Datos malformados | Cuerpo de 100 KB | `comentario de 100,000 caracteres` | 413 | **BLOQUEADO** | Rechazado (límite 16 KB) |
| 12 | D. Tokens | Petición sin token | `(sin Authorization)` | 401 | **BLOQUEADO** | 401 No autorizado |
| 13 | D. Tokens | Token alg=none (sin firma) | `eyJhbGciOiAibm9uZSIsICJ0eXAiOiAiSldUIn0....` | 401 | **BLOQUEADO** | Firma/vigencia verificada: rechazado |
| 14 | D. Tokens | Token firmado con clave del atacante | `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ...` | 401 | **BLOQUEADO** | Firma/vigencia verificada: rechazado |
| 15 | D. Tokens | Token alterado (rol=admin) | `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ...` | 401 | **BLOQUEADO** | Firma/vigencia verificada: rechazado |
| 16 | D. Tokens | Token expirado (robado hace 1 h) | `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ...` | 401 | **BLOQUEADO** | Firma/vigencia verificada: rechazado |
| 17 | E. Replay | Reenvío del mismo pedido (mismo X-Request-Id) | `X-Request-Id=2f1da48a...` | 409 | **BLOQUEADO** | 1er envío HTTP 201, repetición HTTP 409 |
| 18 | E. Replay | Pedido capturado hace 1 hora | `X-Timestamp = ahora - 3600` | 400 | **BLOQUEADO** | Fuera de ventana de 5 min |
| 19 | F. Acceso ajeno (IDOR) | Monterrey pide precios de Texas | `distribuidor_id=1` | 403 | **BLOQUEADO** | 403: solo puede ver su propia lista |
| 20 | G. Fraude de cuenta | Cambio de CLABE con dígito de control falso | `012180001234567890` | 400 | **BLOQUEADO** | CLABE inválida (dígito de control incorrecto) |
| 21 | B. Fuerza bruta | Diccionario de 30 contraseñas a dist_texas | `diccionario.txt` | 429 | **BLOQUEADO** | 30 intentos, ninguno exitoso. Respuestas: {401: 5, 429: 25} |
| 22 | B. Fuerza bruta | Enumeración de usuarios por mensaje | `usuario_inexistente vs dist_monterrey` | 401 | **BLOQUEADO** | 'Credenciales inválidas' vs 'Credenciales inválidas' |

## Extracto de la bitácora de seguridad (últimas 40 líneas)

```json
{"ts": "2026-12-02T19:51:49-0600", "nivel": "WARNING", "evento": "TOKEN_INVALIDO", "motivo": "token inválido: InvalidSignatureError", "ip": "127.0.0.1", "metodo": "GET", "ruta": "/api/precios"}
{"ts": "2026-12-02T19:51:49-0600", "nivel": "WARNING", "evento": "TOKEN_INVALIDO", "motivo": "token expirado", "ip": "127.0.0.1", "metodo": "GET", "ruta": "/api/precios"}
{"ts": "2026-12-02T19:51:49-0600", "nivel": "INFO", "evento": "PEDIDO_CREADO", "usuario": "dist_monterrey", "pedido": "1", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/pedidos"}
{"ts": "2026-12-02T19:51:49-0600", "nivel": "ERROR", "evento": "REPLAY_DETECTADO", "usuario": "dist_monterrey", "request_id": "2f1da48a-9983-47f6-9f83-255f8dad20f9", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/pedidos"}
{"ts": "2026-12-02T19:51:49-0600", "nivel": "WARNING", "evento": "REPLAY_SOSPECHOSO", "usuario": "dist_monterrey", "motivo": "marca de tiempo fuera de ventana", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/pedidos"}
{"ts": "2026-12-02T19:51:49-0600", "nivel": "WARNING", "evento": "ACCESO_DENEGADO", "usuario": "dist_monterrey", "motivo": "intento de ver precios del distribuidor 1", "ip": "127.0.0.1", "metodo": "GET", "ruta": "/api/precios"}
{"ts": "2026-12-02T19:51:49-0600", "nivel": "WARNING", "evento": "ENTRADA_RECHAZADA", "usuario": "dist_monterrey", "motivo": "CLABE inválida (dígito de control incorrecto)", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/cuenta-bancaria/solicitud"}
{"ts": "2026-12-02T19:51:49-0600", "nivel": "WARNING", "evento": "LOGIN_FALLIDO", "usuario": "dist_texas", "motivo": "credenciales", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:49-0600", "nivel": "WARNING", "evento": "LOGIN_FALLIDO", "usuario": "dist_texas", "motivo": "credenciales", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:49-0600", "nivel": "WARNING", "evento": "LOGIN_FALLIDO", "usuario": "dist_texas", "motivo": "credenciales", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_FALLIDO", "usuario": "dist_texas", "motivo": "credenciales", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_FALLIDO", "usuario": "dist_texas", "motivo": "credenciales", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "ERROR", "evento": "CUENTA_BLOQUEADA", "usuario": "dist_texas", "minutos": "15", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_BLOQUEADO", "usuario": "dist_texas", "motivo": "cuenta bloqueada", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_FALLIDO", "usuario": "usuario_inexistente", "motivo": "credenciales", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
{"ts": "2026-12-02T19:51:50-0600", "nivel": "WARNING", "evento": "LOGIN_FALLIDO", "usuario": "dist_monterrey", "motivo": "credenciales", "ip": "127.0.0.1", "metodo": "POST", "ruta": "/api/login"}
```
