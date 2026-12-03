# Evidencia de pruebas de entradas ilegítimas — versión VULNERABLE

- Fecha: 2026-12-02 19:51:49
- Objetivo: `http://127.0.0.1:5001` (laboratorio local)
- Ataques ejecutados: **20** — vulnerables: **18** — bloqueados: **2**

| # | Categoría | Ataque | Payload | HTTP | Resultado | Detalle |
|---|---|---|---|---|---|---|
| 1 | A. Inyección SQL | UNION en búsqueda -> robar hashes | `x' UNION SELECT usuario, password_hash, rol FROM usuarios--` | 200 | **VULNERABLE** | Se filtraron usuarios y hashes de contraseña |
| 2 | A. Inyección SQL | OR 1=1 en precios -> todas las listas | `1 OR 1=1` | 200 | **VULNERABLE** | Se obtuvieron precios de 2 distribuidores |
| 3 | A. Inyección SQL | Comentario SQL en usuario de login | `admin_ti' --` | 401 | **BLOQUEADO** | Contraseña incorrecta |
| 4 | C. Datos malformados | Cantidad negativa | `{'sku': 'TAL-001', 'cantidad': -50}` | 201 | **VULNERABLE** | Aceptado o provocó error interno (sin validación) |
| 5 | C. Datos malformados | Cantidad como texto | `{'sku': 'TAL-001', 'cantidad': 'abc'}` | 500 | **VULNERABLE** | Aceptado o provocó error interno (sin validación) |
| 6 | C. Datos malformados | Cantidad absurda (10^12) | `{'sku': 'TAL-001', 'cantidad': 1000000000000}` | 201 | **VULNERABLE** | Aceptado o provocó error interno (sin validación) |
| 7 | C. Datos malformados | Precio manipulado (campo extra) | `{'sku': 'TAL-001', 'cantidad': 100, 'precio': 0.01}` | 201 | **VULNERABLE** | Aceptado o provocó error interno (sin validación) |
| 8 | C. Datos malformados | XSS en comentario | `{'sku': 'TAL-001', 'cantidad': 1, 'comentario': '&lt;script>alert(1)&lt;/script>'}` | 201 | **VULNERABLE** | Aceptado o provocó error interno (sin validación) |
| 9 | C. Datos malformados | SQL en SKU | `{'sku': "TAL-001'; DROP TABLE pedidos;--", 'cantidad': 1}` | 500 | **VULNERABLE** | Aceptado o provocó error interno (sin validación) |
| 10 | C. Datos malformados | JSON mal formado | `{sku: TAL-001, cantidad:` | 400 | **BLOQUEADO** | Rechazado |
| 11 | C. Datos malformados | Cuerpo de 100 KB | `comentario de 100,000 caracteres` | 201 | **VULNERABLE** | Aceptado |
| 12 | D. Tokens | Petición sin token | `(sin Authorization)` | 200 | **VULNERABLE** | Datos entregados sin autenticación |
| 13 | D. Tokens | Token alg=none (sin firma) | `eyJhbGciOiAibm9uZSIsICJ0eXAiOiAiSldUIn0....` | 200 | **VULNERABLE** | Aceptado |
| 14 | D. Tokens | Token firmado con clave del atacante | `eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ...` | 200 | **VULNERABLE** | Aceptado |
| 15 | E. Replay | Reenvío del mismo pedido (mismo X-Request-Id) | `X-Request-Id=e502387b...` | 201 | **VULNERABLE** | Se crearon 2 pedidos idénticos |
| 16 | E. Replay | Pedido capturado hace 1 hora | `X-Timestamp = ahora - 3600` | 201 | **VULNERABLE** | Aceptado |
| 17 | F. Acceso ajeno (IDOR) | Monterrey pide precios de Texas | `distribuidor_id=1` | 200 | **VULNERABLE** | Vio la lista de precios de otro cliente |
| 18 | G. Fraude de cuenta | Cambio de CLABE con dígito de control falso | `012180001234567890` | 200 | **VULNERABLE** | La CLABE se cambió al instante |
| 19 | B. Fuerza bruta | Diccionario de 30 contraseñas a dist_texas | `diccionario.txt` | 200 | **VULNERABLE** | Contraseña descubierta en el intento 18 (do*********) |
| 20 | B. Fuerza bruta | Enumeración de usuarios por mensaje | `usuario_inexistente vs dist_monterrey` | 401 | **VULNERABLE** | 'El usuario no existe' vs 'Contraseña incorrecta' |
