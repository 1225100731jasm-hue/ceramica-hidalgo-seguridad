# Aseguramiento de la infraestructura de TI y de planta de Cerámica Hidalgo

Unidad V. Seguridad en la programación de redes. Proyecto: caso de estudio y defensa.
Caso 5: Cerámica Hidalgo, «Ventas mayoristas, exportación y producción conectada».

| Rol | Integrante |
|---|---|
| Responsable de políticas y riesgos | Uriel Villalobos |
| Responsable de infraestructura y red | Juan Antonio y Carlos Antonio |
| Responsable de código | Juan Antonio |
| Responsable de pruebas | Carlos Antonio |

El caso es un escenario didáctico. Las cifras, los nombres de distribuidores, el RFC y la CLABE usados en el laboratorio son ficticios.

## Resumen ejecutivo

Cerámica Hidalgo creció sin un plan de TI y hoy tiene una sola red plana en la que conviven los PLC de los hornos, la PC de supervisión, las computadoras de oficina y el Wi-Fi de visitantes. Además usa una cuenta de administrador compartida y sin 2FA en el ERP y la tienda, deja el NAS expuesto a Internet con una carpeta sin contraseña y tiene respaldos que replican el cifrado de un ransomware. Ya estuvo a punto de perder 180,000 pesos por un correo falso.

La propuesta tiene cuatro ideas centrales:

1. **Separar la planta de todo lo demás.** Los hornos (PLC) y su PC de supervisión quedan **en sitio**, en una zona industrial propia, sin Internet para los PLC y con un único canal de soporte del fabricante, controlado y con 2FA.
2. **Todo lo administrativo vive en la nube con identidad individual.** El ERP y la tienda siguen como SaaS, pero con una cuenta por persona y 2FA obligatorio. El portal de distribuidores sale de WordPress y se vuelve una **API segura en contenedor**, donde cada distribuidor ve solo su lista de precios.
3. **Respaldos que un ransomware no puede borrar:** regla 3-2-1-1-0 con copia inmutable en la nube y disco fuera de línea, y pruebas de restauración mensuales.
4. **Saber quién decide.** Hay un plan de respuesta a incidentes con roles, playbooks y un procedimiento para que, si el ERP o la PC de supervisión fallan en temporada alta, **ningún horno se detenga a media cocción**.

Como evidencia práctica entregamos una API de portal de distribuidores con 10 controles de seguridad, una versión vulnerable para comparar, un script que lanza 22 ataques y 29 pruebas automáticas. En el laboratorio, **18 de 20 ataques tuvieron éxito contra la versión vulnerable y 22 de 22 quedaron bloqueados en la versión segura**.

---

## Fase 1. Diagnóstico

### 1.1 Activos críticos

| Activo | Dónde está | Qué lo hace crítico |
|---|---|---|
| Fórmulas de esmaltes sin plomo y parámetros de cocción | NAS, PC de supervisión | Propiedad intelectual: es la ventaja competitiva de la empresa |
| PLC de los 3 hornos | Planta | Detener un horno a media cocción arruina el lote completo |
| PC de supervisión | Planta | Registra las curvas de cocción y es la puerta de entrada del fabricante |
| ERP en la nube | SaaS | Inventario, facturación electrónica, cuentas por cobrar |
| Tienda en línea | SaaS | Ventas y tokens de pago |
| Portal de distribuidores | Hosting compartido | Contratos y listas de precios por cliente |
| Datos personales y fiscales | ERP, NAS | RFC, CURP, NSS, CLABE, nómina (protegidos por la LFPDPPP) |
| Respaldos | NAS + nube | Última línea de defensa ante ransomware |

### 1.2 Tabla de amenazas y vulnerabilidades

Escala: Impacto (I) y Probabilidad (P) de 1 a 5. Riesgo = I × P (≥15 crítico, 8-14 alto, <8 medio).

| ID | Amenaza | Vulnerabilidad detectada en el caso | Activo afectado | I | P | Riesgo |
|---|---|---|---|---|---|---|
| A1 | Movimiento lateral desde un visitante o una laptop infectada hacia los hornos | Red plana: PLC, supervisión, oficina y Wi-Fi de visitantes en el mismo segmento | PLC, supervisión, NAS | 5 | 4 | **20 Crítico** |
| A2 | Toma de control o sabotaje de los PLC | Credenciales de fábrica en los PLC (públicas en manuales) | Producción, lotes | 5 | 4 | **20 Crítico** |
| A3 | Acceso remoto no autorizado a la PC de supervisión | Escritorio remoto del fabricante con ID y contraseña fijos, conocidos desde hace años | Supervisión, fórmulas, PLC | 5 | 4 | **20 Crítico** |
| A4 | Robo de cuenta del ERP o la tienda; fraude; borrado de datos | Una sola cuenta de administrador compartida entre 3 personas, sin 2FA y con correo de recuperación personal | ERP, tienda, datos fiscales | 5 | 4 | **20 Crítico** |
| A5 | Robo de propiedad intelectual y contratos desde Internet | Redirección de puertos al NAS y carpeta «Ventas» sin contraseña | Fórmulas, contratos, facturas | 5 | 5 | **25 Crítico** |
| A6 | Fraude por correo (BEC) con cambio de cuenta bancaria | Sin verificación fuera de banda; correo sin SPF/DKIM/DMARC; ya ocurrió un intento por 180,000 MXN | Finanzas | 4 | 5 | **20 Crítico** |
| A7 | Malware o robo de laptops de vendedores con datos de clientes | Laptops personales sin cifrado, sin antivirus gestionado, sin parches, conectadas a redes de hoteles y ferias | Datos de clientes, credenciales | 4 | 4 | **16 Crítico** |
| A8 | Compromiso del portal (inyección SQL, plugins vulnerables) | WordPress con núcleo y complementos desactualizados en hosting compartido | Portal, listas de precios | 4 | 4 | **16 Crítico** |
| A9 | Fuga de contraseñas de distribuidores | Contraseñas enviadas por WhatsApp en texto claro | Portal | 3 | 4 | 12 Alto |
| A10 | Fuga de información comercial entre clientes | Todos los distribuidores ven la misma lista de precios (sin autorización por objeto) | Contratos, precios | 3 | 5 | **15 Crítico** |
| A11 | Ransomware que cifra el NAS y también el respaldo | La sincronización con la nube replica archivos borrados y cifrados; nunca se ha probado una restauración | Todos los datos | 5 | 3 | **15 Crítico** |
| A12 | Paro prolongado en temporada alta por mala coordinación | No hay plan de respuesta ni responsable de decidir; TI de medio tiempo | Producción, ventas | 4 | 3 | 12 Alto |
| A13 | Uso indebido del Wi-Fi de visitantes (escaneo, ataque a equipos internos) | Visitantes en la misma red que todo lo demás | Toda la red | 4 | 3 | 12 Alto |
| A14 | Dependencia de terceros (fabricante, hosting, SaaS) | Sin contratos de seguridad ni control sobre cómo acceden | Supervisión, portal | 3 | 3 | 9 Alto |

### 1.3 Políticas de seguridad vinculadas a acciones verificables

| # | Política | Acción concreta | Cómo se verifica | Mitiga | Responsable |
|---|---|---|---|---|---|
| P1 | **Segmentación por zonas.** Ningún equipo de visitantes, personal u oficina puede comunicarse con la zona industrial. | 7 VLAN (oficina, servidores, visitantes, Wi-Fi personal, supervisión, PLC, gestión) y ACL de entrada con denegación por defecto | Los ping de oficina y visitantes hacia PLC y NAS fallan en el simulador; `show access-lists` muestra coincidencias en las reglas deny | A1, A13 | Infraestructura |
| P2 | **Cero credenciales de fábrica.** Todo equipo se configura con credenciales únicas antes de entrar en producción. | Cambiar las claves de los 3 PLC y de la PC de supervisión; guardarlas en el gestor de contraseñas (bóveda «Planta») | Inventario firmado con fecha del cambio; intento de acceso con la clave del manual falla | A2 | Infraestructura |
| P3 | **Acceso de terceros controlado.** El fabricante solo entra por un canal con 2FA, aprobado por producción, con ventana de tiempo y sesión grabada. | Retirar la herramienta con ID fijo; usar broker/VPN con 2FA y cuenta nominal del técnico; firewall que solo permite HTTPS saliente de supervisión a ese broker | La herramienta antigua ya no está instalada; bitácora de cada sesión con aprobador, hora y duración | A3, A14 | Políticas y riesgos |
| P4 | **Una persona, una cuenta.** Prohibidas las cuentas compartidas; mínimo privilegio por rol. | Cuentas individuales en ERP y tienda (gerente: admin; contador: finanzas; diseñadora: catálogo); 2 cuentas de emergencia guardadas en sobre sellado | Reporte de usuarios del ERP sin cuentas genéricas; revisión trimestral de permisos | A4 | Políticas y riesgos |
| P5 | **2FA obligatorio** en todo acceso administrativo, correo, ERP, tienda, VPN y portal (administradores). | Activar 2FA con app autenticadora o llave FIDO2; correo de recuperación corporativo, nunca personal | Reporte del IdP: 100 % de usuarios con 2FA; prueba de inicio de sesión sin segundo factor rechazada | A4, A7 | Políticas y riesgos |
| P6 | **Nada interno publicado en Internet.** Prohibidas las redirecciones de puertos. | Eliminar el reenvío al NAS; acceso remoto solo por VPN con 2FA; carpeta «Ventas» con permisos por grupo | Escaneo externo del IP público sin puertos abiertos; `ACL_INTERNET_IN` solo admite respuestas | A5 | Infraestructura |
| P7 | **Verificación fuera de banda de cambios bancarios.** Ningún cambio de CLABE se aplica por correo o WhatsApp. | Llamar al teléfono registrado previamente (no al del correo), doble aprobación y espera de 24 h; el portal valida CLABE y deja la solicitud pendiente | Bitácora `ALERTA_CAMBIO_CUENTA_BANCARIA`; formato de verificación firmado | A6 | Políticas y riesgos |
| P8 | **Protección del correo.** | SPF, DKIM y DMARC (p=quarantine → reject); etiqueta «EXTERNO» en correos de fuera; capacitación antiphishing trimestral | Consulta DNS de los registros; resultado del simulacro de phishing | A6 | Infraestructura |
| P9 | **Equipos que salen de la oficina, protegidos.** | Laptops propiedad de la empresa (o inscritas en MDM): cifrado de disco, EDR gestionado, parches automáticos, VPN siempre activa en redes públicas | Consola MDM: 6/6 laptops cumplen; reporte de cumplimiento mensual | A7 | Infraestructura |
| P10 | **Desarrollo seguro del portal.** | Reemplazar WordPress por la API segura: validación por lista blanca, consultas parametrizadas, token JWT, secretos en variables de entorno, bitácora | `pytest` (29 pruebas en verde) y `ataques.py` con 0 vulnerables antes de cada despliegue | A8, A10 | Código |
| P11 | **Credenciales nunca por canales inseguros.** | Altas de distribuidores con enlace de activación de un solo uso que caduca en 24 h; ninguna contraseña por WhatsApp | Revisión de que no hay contraseñas en chats; registro de activaciones | A9 | Código |
| P12 | **Respaldos 3-2-1-1-0.** | 3 copias, 2 medios, 1 fuera del sitio, 1 inmutable o fuera de línea, 0 errores en la prueba de restauración | `verificar_respaldo.py` con resultado «íntegro» cada mes; acta de restauración | A11 | Infraestructura |
| P13 | **Monitoreo y respuesta a incidentes.** | SIEM Wazuh con alertas; plan con roles, playbooks y contactos; simulacro semestral | Alertas recibidas en las pruebas; acta del simulacro | A11, A12 | Políticas y riesgos |
| P14 | **Contratos con terceros.** | Cláusulas de seguridad y confidencialidad con el fabricante, hosting y SaaS: notificación de incidentes en 72 h, 2FA y derecho a auditar accesos | Contratos firmados y archivados | A14 | Políticas y riesgos |

---

## Fase 2. Modelo de implementación

### 2.1 Matriz comparativa

Cada celda indica si el modelo resulta favorable (+), aceptable con reservas (~) o desfavorable (–) para una PyME con una persona de TI de medio tiempo.

| Criterio | Bare-metal (en sitio) | Nube (SaaS/IaaS) | Contenedores | Orquestador (Kubernetes) |
|---|---|---|---|---|
| Control físico y de red | (+) Total | (–) Depende del proveedor | (~) Según dónde corran | (~) Según dónde corran |
| Disponibilidad si cae Internet | (+) Sigue operando | (–) Sin servicio | (~) Igual que el host | (~) Igual que el clúster |
| Latencia y tiempo real (control de hornos) | (+) Determinista | (–) No apto | (–) No apto para control | (–) No apto para control |
| Parches y mantenimiento | (–) Todo a cargo de la empresa | (+) El proveedor parcha | (~) Imagen se reconstruye fácil | (–) Complejo |
| Aislamiento y superficie de ataque | (~) Depende de la red | (+) Buen aislamiento de inquilinos | (+) Usuario sin privilegios, sistema de archivos de solo lectura | (+) Políticas de red y namespaces, pero más piezas que configurar mal |
| Manejo de secretos | (~) Manual | (+) Bóveda del proveedor | (+) Variables de entorno / secretos, fuera de la imagen | (+) Secrets de K8s (cifrar en reposo) |
| Escalamiento en temporada alta | (–) Comprar hardware | (+) Inmediato | (+) Rápido | (+) Automático |
| Respaldo y recuperación | (~) Manual | (+) Integrado | (+) Imagen + volumen = redespliegue en minutos | (+) Declarativo |
| Habilidades requeridas | Media | Baja | Media | **Alta** |
| Costo inicial / mensual (PyME) | Alto / bajo | Bajo / medio | Bajo / bajo | Medio / alto |
| Cumplimiento (LFPDPPP, PCI) | (~) Todo bajo su responsabilidad | (+) Responsabilidad compartida y certificaciones del proveedor | (~) Depende del host | (~) Depende del host |

### 2.2 Decisión: esquema híbrido

| Componente | Modelo elegido | Justificación de seguridad y costo |
|---|---|---|
| PLC y PC de supervisión | **Bare-metal en sitio**, zona industrial aislada | El control de hornos necesita tiempo real y no puede depender de Internet: una caída a media cocción destruye el lote. Mover el control a la nube agregaría un punto de falla externo. |
| ERP (inventario, facturación, CxC) | **Nube SaaS** (se mantiene) | El proveedor parcha y respalda. El riesgo real estaba en la cuenta compartida, que se corrige con P4 y P5. |
| Tienda en línea | **Nube SaaS** (se mantiene) | La pasarela tokeniza las tarjetas, así que el cumplimiento PCI queda a cargo del proveedor. La empresa nunca toca números de tarjeta. |
| Portal de distribuidores | **Contenedor** en un proveedor de nube (VPS o servicio de contenedores gestionado), detrás de un proxy TLS y un WAF | Sale del hosting compartido con WordPress. El contenedor corre sin privilegios, con sistema de archivos de solo lectura y secretos inyectados en tiempo de ejecución (definidos en `Dockerfile` y `docker-compose.yml`). Si se compromete, se reconstruye desde la imagen en minutos. |
| Orquestador (Kubernetes) | **Descartado por ahora** | Para un solo servicio y una persona de TI de medio tiempo, Kubernetes agrega complejidad y más configuraciones que pueden quedar mal. Se reevalúa si el portal llega a 3 o más servicios o necesita alta disponibilidad multizona. |
| Respaldos | **Nube con inmutabilidad + disco fuera de línea** | La copia inmutable (bloqueo de objetos de 30 días) no se puede borrar ni cifrar aunque el atacante tenga la contraseña. El disco USB rotado semanalmente cubre una falla del proveedor. |
| Identidad | **Nube (IdP)**: Microsoft 365 Business Premium o Google Workspace | Un solo lugar para crear y dar de baja cuentas, con 2FA, acceso condicional y SSO hacia el ERP y la tienda. |
| NAS | **En sitio**, sin exposición a Internet | Archivos de trabajo diario con acceso rápido en la LAN. Los vendedores llegan por VPN. |

**Cómo se conectan ambos mundos:** solo con conexiones **salientes y cifradas** desde el sitio. El NAS sube respaldos por HTTPS, la PC de supervisión abre un túnel saliente al broker del fabricante solo en la ventana autorizada, y los vendedores entran por VPN con 2FA. **Desde Internet no se inicia ninguna conexión hacia adentro** (`ACL_INTERNET_IN`).

### 2.3 Costo estimado

Montos referenciales para dimensionar el proyecto. Deben cotizarse con proveedores antes de decidir.

| Concepto | Tipo | Estimado |
|---|---|---|
| Firewall UTM (pfSense/OPNsense en mini PC o FortiGate de entrada) | Único | 8,000 – 25,000 MXN |
| Switch administrable para planta | Único | 3,000 – 8,000 MXN |
| Mini PC para SIEM Wazuh (software libre) | Único | 7,000 – 12,000 MXN |
| Discos USB para rotación (x2) | Único | 3,000 – 5,000 MXN |
| IdP con 2FA, MDM y EDR para ~25 usuarios de oficina | Mensual | Según licencia por usuario |
| Almacenamiento inmutable en la nube (~1 TB) | Mensual | Bajo (cobro por GB) |
| VPS o servicio de contenedores para el portal | Mensual | Bajo |
| Gestor de contraseñas empresarial | Mensual | Bajo |

La lógica de costo es simple: **un solo lote perdido en temporada alta o un fraude como el de 180,000 MXN cuesta más que la inversión inicial completa.** Se prioriza lo gratuito o de bajo costo que reduce riesgos críticos: cambiar credenciales, activar 2FA, cerrar el puerto del NAS y segmentar con el equipo existente.

---

## Fase 3. Red segura

### 3.1 Diagrama

![Figura 1. Red segmentada en siete VLAN, con la planta en un switch propio.](img/red_segmentada.png)

![Figura 2. Qué queda en sitio, qué se va a la nube y cómo se conectan.](img/arquitectura.png)

### 3.2 Zonas y direccionamiento

| VLAN | Zona | Red | Nivel de confianza | Salida a Internet |
|---|---|---|---|---|
| 10 | Oficina (12 PCs) | 192.168.10.0/24 | Media | Sí |
| 20 | Servidores (NAS, SIEM) | 192.168.20.0/24 | Alta | Solo HTTPS (respaldos, actualizaciones) |
| 30 | Visitantes | 192.168.30.0/24 | Nula | Solo web y DNS |
| 40 | Wi-Fi de personal (celulares) | 192.168.40.0/24 | Baja | Solo web y DNS |
| 50 | Supervisión de hornos (DMZ industrial) | 192.168.50.0/24 | Alta (crítica) | Solo HTTPS al broker del fabricante |
| 60 | PLC de hornos | 192.168.60.0/24 | Máxima (crítica) | **No** (sin NAT) |
| 99 | Gestión de red | 192.168.99.0/24 | Alta | No |

La zona industrial sigue el modelo de zonas y conductos de IEC 62443 y la arquitectura en capas de NIST SP 800-82: los PLC (nivel 1) solo hablan con la supervisión (nivel 2), y la supervisión es el único equipo que conversa, de forma limitada, con TI y con el exterior. Además, la planta tiene un **switch físico separado** para que nadie pueda conectar una laptop a la red de hornos desde la oficina.

### 3.3 Matriz de flujos permitidos (todo lo demás se deniega)

| Origen → Destino | Oficina | Servidores | Visitantes | Supervisión | PLC | Gestión | Internet |
|---|---|---|---|---|---|---|---|
| **Oficina** | — | NAS: 445, 443 | No | Solo PC del jefe de producción: 443 | No | Solo PC de TI: 22 | Sí |
| **Servidores** | Solo respuestas | — | No | Solo respuestas | No | No | 443, DNS |
| **Visitantes** | No | No | — | No | No | No | 80, 443, DNS |
| **Wi-Fi personal** | No | No | No | No | No | No | 80, 443, DNS |
| **Supervisión** | Solo respuestas | NAS 445, SIEM 514/1514 | No | — | Modbus 502 | No | Solo 8.8.8.50:443 (broker) |
| **PLC** | No | No | No | Solo respuestas | — | No | No |
| **Gestión** | Respuestas a PC de TI | Syslog 514 | No | No | No | — | No |
| **Internet** | No | No | No | No | No | No | — |

### 3.4 Reglas de firewall/ACL justificadas

Estas son las reglas que más pesan en la seguridad de la red y la razón de cada una. La configuración completa del router forma parte del repositorio del equipo (`red/packet_tracer/01_R1-GATEWAY.txt`).

| ACL (entrada) | Regla | Justificación |
|---|---|---|
| ACL_OFICINA_IN | `deny ip 192.168.10.0 0.0.0.255 192.168.0.0 0.0.255.255` después de los permisos puntuales | Una PC de oficina infectada (por ejemplo, por el correo falso) no puede llegar a los PLC ni a la supervisión. |
| ACL_OFICINA_IN | `permit tcp host 192.168.10.20 host 192.168.50.10 eq 443` | Excepción mínima: solo el jefe de producción consulta la HMI y solo por HTTPS. |
| ACL_PLC_IN | `permit tcp 192.168.60.0 0.0.0.255 eq 502 host 192.168.50.10 established` y `deny ip any any` | Los PLC nunca inician conexiones; solo responden a la supervisión. Si un PLC se compromete, no puede propagar nada. |
| ACL_SUPERVISION_IN | `permit tcp host 192.168.50.10 host 8.8.8.50 eq 443` | Único canal hacia el fabricante: saliente, cifrado y hacia un destino fijo. Sustituye al escritorio remoto con ID fijo. |
| ACL_VISITANTES_IN | `deny ip 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255` | Los visitantes solo navegan; no ven ningún equipo interno. |
| ACL_SERVIDORES_IN | `deny ip 192.168.20.0 0.0.0.255 192.168.0.0 0.0.255.255` | Los servidores nunca inician conexiones internas. Así se limita la propagación de un ransomware desde el NAS. |
| ACL_INTERNET_IN | Solo `established`, respuestas DNS y `echo-reply` | Cierra la redirección de puertos al NAS. Desde Internet no se inicia nada. |
| NAT_INTERNO | No incluye 192.168.60.0 ni 192.168.99.0 | Los PLC y la gestión no tienen ruta de salida a Internet aunque alguien cambie una ACL. |
| ACL_VTY | `permit host 192.168.10.2` + `transport input ssh` | Solo TI administra los equipos y solo por SSH v2; Telnet está deshabilitado. |

**Endurecimiento de switches:** port-security con MAC sticky (1 MAC en servidores, supervisión y PLC; 2 en PCs), puertos sin uso apagados en la VLAN 998, VLAN nativa 999 sin equipos, `switchport nonegotiate` (sin DTP), BPDU guard, DHCP snooping y gestión solo por SSH desde la VLAN 99.

### 3.5 Wi-Fi

- **SSID «Invitados»:** VLAN 30, WPA2/WPA3-Personal con clave que se rota cada mes, aislamiento de clientes activado y portal de bienvenida con términos de uso.
- **SSID «Personal»:** VLAN 40, WPA2/WPA3. Es para celulares personales y solo da Internet.
- Las PCs de oficina van **por cable**. Si alguna requiere Wi-Fi, se usa WPA2/WPA3-Enterprise (802.1X) con la cuenta del IdP.

### 3.6 Trabajo remoto de vendedores

- **VPN WireGuard con 2FA** al firewall de la oficina, que da acceso solo al NAS (carpeta «Ventas», solo lectura) y nunca a la planta.
- La VPN se activa automáticamente en redes que no son de la empresa (hoteles y ferias).
- El ERP y el correo se usan directamente por SSO del IdP con 2FA y acceso condicional: solo desde equipos que cumplen la política del MDM.

### 3.7 Configuración en simulador y pruebas

La red se montó en Cisco Packet Tracer con un router 2911 como puerta de enlace, un switch para la oficina, otro switch independiente para la planta y un router que simula al proveedor de Internet. Para validarla se definieron 19 pruebas de conectividad, cada una con su resultado esperado; las más representativas se documentan en la sección siguiente.

### 3.8 Resultados obtenidos en Packet Tracer

La topología se armó en Cisco Packet Tracer con las configuraciones de `red/packet_tracer/` y se probó con paquetes ICMP (Simple PDU). Los resultados coinciden con lo esperado: el tráfico que necesita el negocio pasa, y el que cruza zonas sin justificación se bloquea.

| Origen | Destino | Resultado esperado | Resultado obtenido | ¿Coincide? |
|---|---|---|---|---|
| PC-OFICINA-1 | NAS (192.168.20.10) | Permitido | Successful | Sí |
| PC-OFICINA-1 | PLC-HORNO-1 (192.168.60.11) | Bloqueado | Failed | Sí |
| VISITANTE | NAS (192.168.20.10) | Bloqueado | Failed | Sí |
| VISITANTE | SRV-INTERNET (8.8.8.8) | Permitido (solo Internet) | Successful | Sí |
| PC-SUPERVISION | PLC-HORNO-1 (192.168.60.11) | Permitido | Successful | Sí |

Contadores de `show access-lists` en R1-GATEWAY después de las pruebas:

| ACL | Regla | Coincidencias | Qué demuestra |
|---|---|---|---|
| ACL_OFICINA_IN | 110 `deny ip 192.168.10.0 0.0.0.255 192.168.0.0 0.0.255.255` | 1 | El intento de la oficina hacia el PLC fue bloqueado por esta regla |
| ACL_OFICINA_IN | 50 `permit icmp ... host 192.168.20.10 echo` | 4 | El ping permitido de la oficina al NAS pasó |
| ACL_VISITANTES_IN | 30 `deny ip 192.168.30.0 0.0.0.255 192.168.0.0 0.0.255.255` | 5 | Los intentos del visitante hacia el NAS fueron bloqueados |
| NAT_INTERNO | 30 `permit 192.168.30.0 0.0.0.255` | 6 | Los visitantes salen a Internet por NAT |

Evidencia: capturas de la lista de PDU y de `show access-lists` en `evidencia/Evidencia de pruebas - Ceramica Hidalgo.pdf` (evidencias 8 y 9) y archivo `red/ceramica-hidalgo.pkt`.

---

## Fase 4. Protección y pruebas

### 4.1 Aplicación protegida

Se reemplaza el portal WordPress por una **API REST en Python (Flask)**: el *Portal de Distribuidores*. Ahí cada distribuidor consulta su lista de precios, levanta pedidos y solicita cambios de cuenta bancaria. El código está en `app/portal/`.

| # | Control (rúbrica) | Dónde está en el código | Qué hace |
|---|---|---|---|
| 1 | **Validación de entradas** | `validacion.py` | Lista blanca: tipos exactos, rangos, longitudes y patrones; rechaza campos no esperados (asignación masiva); valida el dígito de control de la CLABE; límite de 16 KB por petición. |
| 2 | **Autenticación por token** | `autenticacion.py` | JWT HS256 de 15 min con `iss`, `aud` y `jti`; solo se acepta HS256 (rechaza `alg:none`); revocación al cerrar sesión. |
| 3 | **Secretos en variables de entorno** | `config.py`, `generar_env.py`, `.gitignore` | Ningún secreto en el código. El `.env` se genera con valores aleatorios y no se sube. La app no arranca si falta `JWT_SECRET` o tiene menos de 32 caracteres. |
| 4 | **Registro de eventos** | `bitacora.py` | Bitácora JSON con 15 tipos de evento, protegida contra inyección de líneas; nunca registra contraseñas ni tokens. |
| 5 | Bloqueo contra fuerza bruta | `autenticacion.py`, `app.py` | 5 fallos por usuario o 20 por IP: 15 minutos de bloqueo. Mismo mensaje exista o no el usuario. |
| 6 | Verificación en dos pasos (TOTP, RFC 6238) | `autenticacion.py` | Obligatoria para administradores y se vuelve a pedir para aprobar cambios de cuenta (step-up). |
| 7 | Consultas parametrizadas | `app.py`, `db.py` | Todas las consultas usan `?`; nunca se concatena texto. |
| 8 | Autorización por objeto (anti-IDOR) | `app.py` (`/api/precios`) | Cada distribuidor ve solo su lista; un intento de ver otra lista se registra como `ACCESO_DENEGADO`. |
| 9 | Anti-repetición (replay) | `app.py` (`/api/pedidos`) | Exige `X-Request-Id` (UUIDv4) único y `X-Timestamp` dentro de 5 minutos. |
| 10 | Cabeceras de seguridad y errores genéricos | `app.py` | CSP, `nosniff`, `X-Frame-Options`, HSTS y `no-store`; los errores no muestran trazas internas; `debug=False`. |
| + | Contenedor endurecido | `Dockerfile`, `docker-compose.yml` | Usuario sin privilegios, sistema de archivos de solo lectura, `cap_drop: ALL`, `no-new-privileges`, secretos fuera de la imagen. |
| + | Anti-fraude BEC | `app.py` (`/api/cuenta-bancaria/solicitud`) | Un cambio de CLABE nunca se aplica solo: queda pendiente de verificación telefónica y de aprobación con 2FA. |

### 4.2 Metodología de pruebas

- **Entorno:** laboratorio local (127.0.0.1). El script `ataques.py` se niega a atacar cualquier otra dirección.
- **Antes / después:** la misma batería se ejecuta contra `app_vulnerable.py`, que reproduce los errores del portal actual, y contra la versión segura.
- **Herramientas:** `pruebas/ataques.py` (Python + requests) y `pruebas/test_seguridad.py` (pytest, 29 pruebas).
- **Evidencia:** `evidencia/reporte_vulnerable.md`, `evidencia/reporte_seguro.md` (con extracto de la bitácora), `evidencia/pytest_resultado.txt` y las capturas de pantalla de la ejecución en la computadora del equipo (evidencias 1 a 7 de `evidencia/Evidencia de pruebas - Ceramica Hidalgo.pdf`).

### 4.3 Resultados

| Categoría | Ataque | Versión vulnerable | Versión segura | Corrección aplicada |
|---|---|---|---|---|
| Inyección SQL | `x' UNION SELECT usuario, password_hash, rol FROM usuarios--` en búsqueda | 200: filtró usuarios y hashes | Bloqueado (400) | Lista blanca en la búsqueda + consulta parametrizada |
| Inyección SQL | `distribuidor_id=1 OR 1=1` | 200: precios de todos los clientes | Bloqueado (400) | Validación numérica + parámetro `?` |
| Inyección SQL | `admin_ti' --` en login | 401 (el hash lo frenó) | Bloqueado (400) | Patrón de usuario `[a-z0-9_]{3,30}` |
| Fuerza bruta | Diccionario de 30 contraseñas contra `dist_texas` | Contraseña descubierta en el intento 18 | Bloqueado: 5 × 401 y luego 25 × 429 | Bloqueo de 15 min + evento `CUENTA_BLOQUEADA` |
| Fuerza bruta | Enumeración de usuarios por mensaje | «El usuario no existe» vs «Contraseña incorrecta» | Bloqueado: mismo mensaje | Respuesta única + hash ficticio (mismo tiempo de respuesta) |
| Datos malformados | Cantidad negativa, texto o 10^12 | 201 / 500 | Bloqueado (400) | Tipo entero exacto y rango 1–5000 |
| Datos malformados | Campo extra `precio: 0.01` | 201: pedido con precio manipulado | Bloqueado (400) | Rechazo de campos no esperados; el precio sale de la BD |
| Datos malformados | `<script>` en comentario | 201: guardado | Bloqueado (400) | Patrón de comentario sin `< > ' "` |
| Datos malformados | SQL en SKU (`DROP TABLE`) | 500 | Bloqueado (400) | Patrón `[A-Z]{3}-\d{3}` |
| Datos malformados | Cuerpo de 100 KB | 201 | Bloqueado (413) | `MAX_CONTENT_LENGTH` de 16 KB |
| Tokens | Sin token / `alg:none` / clave del atacante | 200 | Bloqueado (401) | Firma HS256 obligatoria, lista blanca de algoritmos |
| Tokens | Token alterado (`rol=admin`) / token expirado | — | Bloqueado (401) | Verificación de firma y `exp` |
| Replay | Mismo pedido reenviado | 2 pedidos idénticos | Bloqueado (409) | `X-Request-Id` único en tabla de nonces |
| Replay | Pedido con marca de tiempo de hace 1 h | 201 | Bloqueado (400) | Ventana de 5 minutos |
| IDOR | Monterrey pide precios de Texas | 200 | Bloqueado (403) | Autorización por objeto con el `dist` del token |
| Fraude BEC | CLABE con dígito de control falso | 200: aplicada al instante | Bloqueado (400) | Validación de CLABE + flujo pendiente + 2FA |
| **Total** | | **18 de 20 vulnerables** | **22 de 22 bloqueados** | |

**Pruebas automáticas:** 29 de 29 pruebas de pytest aprobadas (`evidencia/pytest_resultado.txt`).

### 4.4 Vulnerabilidades no mitigadas y siguiente etapa

| Pendiente | Por qué no se cubrió | Cómo se haría |
|---|---|---|
| TLS en la propia API | En el laboratorio corre en HTTP local | Proxy inverso Caddy/NGINX con certificado Let's Encrypt; HSTS ya está en las cabeceras |
| Reutilización de un código TOTP dentro de su ventana de 30 s | Fuera del alcance de la demo | Guardar el último contador usado por usuario |
| Bloqueo por usuario aprovechable para bloquear cuentas ajenas (DoS) | Es el compromiso habitual entre seguridad y disponibilidad | CAPTCHA tras 3 fallos y bloqueo progresivo en lugar de fijo |
| Bloqueos y nonces en SQLite | Suficiente para un solo contenedor | Redis compartido si se escala a varias réplicas |
| Firma HMAC de cada pedido | El token + nonce cubren el caso | Firmar el cuerpo con una clave por distribuidor |
| Seguridad de los propios PLC (firmware, protocolo Modbus sin autenticación) | Modbus/TCP no autentica por diseño | Segmentación (hecha) + firewall industrial con inspección Modbus y actualizaciones del fabricante |

---

## Fase 5. Protección de laptops, respaldos, monitoreo, respuesta y continuidad

### 5.1 Laptops de vendedores

| Control | Implementación |
|---|---|
| Propiedad | La empresa entrega 6 laptops (o inscribe las personales en MDM con contenedor de trabajo) |
| Cifrado de disco | BitLocker (Windows) o FileVault (macOS), con clave de recuperación guardada en el MDM |
| Antimalware | EDR gestionado (por ejemplo, Microsoft Defender for Business) con alertas a TI |
| Actualizaciones | Parches automáticos; el equipo que no cumple pierde acceso por acceso condicional |
| Red | VPN siempre activa en redes públicas; el firewall local bloquea conexiones entrantes |
| Pérdida o robo | Borrado remoto desde el MDM y reporte en menos de 1 hora |
| Cuentas | Usuario estándar, sin privilegios de administrador; contraseñas en el gestor |

### 5.2 Respaldos que resisten ransomware (3-2-1-1-0)

| Copia | Medio | Frecuencia | Retención | Protección |
|---|---|---|---|---|
| 1. Original | NAS (RAID + snapshots de solo lectura cada 4 h) | Continuo | 14 días de snapshots | Snapshots no modificables desde la red |
| 2. Nube inmutable | Almacenamiento de objetos con bloqueo de objetos (WORM) | Diario, incremental | 30 días diarios + 12 mensuales | Cuenta separada con 2FA; las credenciales del NAS **solo pueden escribir, no borrar** |
| 3. Fuera de línea | 2 discos USB cifrados, en rotación | Semanal | 1 en la oficina (desconectado) + 1 en casa de la dueña | Desconectado = intocable para un ransomware |
| ERP / tienda | Exportación desde el SaaS | Semanal | 12 semanas | Copia en la nube inmutable |
| Configuraciones | Router, switches, PLC (programas y parámetros), PC de supervisión (imagen) | Cada cambio | Últimas 5 versiones | Copia fuera de línea |

- **La sincronización actual se elimina**, porque replica los archivos cifrados. Se sustituye por respaldo versionado.
- **Prueba de restauración mensual:** se restaura una carpeta al azar y se ejecuta `scripts/verificar_respaldo.py`, que compara SHA-256 y alerta si detecta extensiones o cambios masivos típicos de ransomware. El resultado se guarda en un acta.
- **RPO y RTO objetivo:** fórmulas y contratos, RPO 24 h y RTO 4 h; PC de supervisión, RTO 2 h con una imagen de reserva lista en un disco de repuesto.

### 5.3 Monitoreo

SIEM **Wazuh** (software libre) en una mini PC (VLAN 20), alimentado por la bitácora del portal, el syslog del router y los switches, los agentes de las PCs y de la PC de supervisión, y los registros del IdP.

| Alerta | Origen | Acción |
|---|---|---|
| `CUENTA_BLOQUEADA` o más de 10 `LOGIN_FALLIDO` en 5 min | Portal | Revisar IP; bloquear en el WAF si es externa |
| `ALERTA_CAMBIO_CUENTA_BANCARIA` | Portal | Activar el procedimiento de verificación telefónica (P7) |
| `REPLAY_DETECTADO`, `ACCESO_DENEGADO` repetido | Portal | Contactar al distribuidor; rotar su contraseña |
| Coincidencias en reglas `deny` hacia la VLAN 60 | Router | Investigar el equipo de origen de inmediato |
| Sesión del fabricante fuera de ventana autorizada | Broker | Cortar la sesión y avisar a la gerente |
| Muchos archivos renombrados o modificados en el NAS | Agente | Playbook de ransomware |
| Inicio de sesión de administrador desde un país inusual | IdP | Bloquear la cuenta y verificar con el usuario |

Cada lunes, TI revisa durante 15 minutos el tablero de Wazuh y las alertas de la semana.

### 5.4 Plan de respuesta a incidentes

**Roles (quién decide):**

| Rol | Persona | Decide / hace |
|---|---|---|
| Líder del incidente | Dueña (suplente: gerente) | Declara el incidente, autoriza paros, pagos y comunicación externa |
| Responsable técnico | TI (suplente: proveedor de TI externo bajo contrato) | Contiene, investiga y recupera |
| Responsable de producción | Jefe de producción | **Único que decide sobre los hornos** |
| Finanzas | Contador | Congela pagos y contacta al banco |
| Comunicación | Gerente | Clientes, distribuidores y, si hay datos personales afectados, avisos según la LFPDPPP |
| Proveedores | Fabricante de hornos, proveedor del ERP, hosting | Soporte según contrato |

**Fases:** Preparación → Detección → Contención → Erradicación → Recuperación → Lecciones aprendidas (NIST SP 800-61).

**Playbooks resumidos:**

1. **Ransomware en oficina o NAS:** desconectar el equipo de la red (no apagarlo); el router bloquea la VLAN afectada; **la zona industrial sigue operando porque está aislada**; restaurar desde la copia inmutable; no pagar rescate sin asesoría legal.
2. **Correo de cambio de cuenta bancaria:** no responder al correo; llamar al número registrado previamente; congelar el pago; si ya se transfirió, llamar al banco en la primera hora para solicitar la retención.
3. **Cuenta del ERP o la tienda comprometida:** cerrar sesiones activas desde el IdP, cambiar la contraseña, revisar el 2FA y los cambios recientes (precios, cuentas bancarias, usuarios nuevos).
4. **Acceso sospechoso a la PC de supervisión:** cortar la sesión del broker y desconectar la PC de supervisión de la red. **No se apagan los hornos:** los PLC ejecutan la curva de cocción por sí mismos; la PC solo supervisa y registra.
5. **Laptop perdida o robada:** borrado remoto, revocar sesiones y cambiar contraseñas del usuario.

### 5.5 Continuidad de la producción en temporada alta

| Escenario | Qué pasa | Qué se hace |
|---|---|---|
| Cae la PC de supervisión a media cocción | Los PLC siguen ejecutando la curva programada | El operador registra en papel (formato impreso) temperaturas del panel del horno cada 30 min; TI levanta la imagen de reserva en máx. 2 h |
| Cae el ERP | No se puede facturar ni consultar inventario | Pedidos en hoja de contingencia; facturación diferida; contacto con el soporte del proveedor |
| Cae Internet | No hay ERP, tienda ni correo | La planta y el NAS siguen operando; respaldo de Internet con módem LTE para oficina (no para planta) |
| Ransomware en oficina | Oficina detenida | Planta aislada sigue operando; recuperación desde copia inmutable |
| El fabricante necesita entrar con urgencia | — | Aprobación por teléfono del jefe de producción y ventana de 2 h en el broker |

**Antes de cada temporada alta** (ferias de exportación y fin de año): congelar cambios de TI 2 semanas antes, ejecutar una restauración de prueba, revisar que la imagen de reserva de la PC de supervisión esté actualizada, confirmar los teléfonos de emergencia y hacer un simulacro de 30 minutos.

### 5.6 Protección de datos personales y propiedad intelectual

- **Datos personales (nómina, CURP, NSS, cuentas):** acceso solo para el rol de contador; aviso de privacidad actualizado; inventario de dónde están los datos; borrado seguro al terminar su finalidad, conforme a la LFPDPPP.
- **Fórmulas de esmaltes y parámetros de cocción:** carpeta cifrada en el NAS con acceso solo para producción y dueña; nunca en laptops de vendedores; acuerdos de confidencialidad con empleados y con el fabricante; marca de agua en documentos.
- **Tokens de pago:** la empresa no almacena tarjetas; la pasarela de la tienda las tokeniza.

---

## Plan de implementación por etapas

| Etapa | Plazo | Acciones | Costo |
|---|---|---|---|
| 1. Urgente | Semana 1 | Cerrar la redirección de puertos al NAS, contraseña en «Ventas», cuentas individuales y 2FA en ERP y tienda, correo de recuperación corporativo, cambiar credenciales de PLC, retirar el escritorio remoto con ID fijo, procedimiento de verificación de cambios bancarios | Casi nulo |
| 2. Corto plazo | Mes 1 | VLAN y ACL con el equipo actual (o firewall nuevo), Wi-Fi separado, SPF/DKIM/DMARC, respaldo inmutable y USB, primera restauración de prueba | Bajo |
| 3. Mediano plazo | Meses 2–3 | Migrar el portal a la API en contenedor, MDM + EDR + cifrado en laptops, VPN para vendedores, broker para el fabricante | Medio |
| 4. Continuo | Trimestral | Wazuh, simulacros de incidentes, capacitación antiphishing, revisión de cuentas y permisos | Bajo |

---

## Fuentes y herramientas

- OWASP Top 10:2021 y OWASP Application Security Verification Standard (ASVS) 4.0.3.
- OWASP Cheat Sheet Series: Input Validation, SQL Injection Prevention, JSON Web Token, Logging, Authentication.
- NIST SP 800-82 Rev. 3, *Guide to Operational Technology (OT) Security* (2023).
- ISA/IEC 62443, modelo de zonas y conductos para sistemas de control industrial.
- NIST Cybersecurity Framework 2.0 (2024) y NIST SP 800-61, *Computer Security Incident Handling Guide*.
- CIS Critical Security Controls v8.
- CISA, *#StopRansomware Guide*.
- RFC 6238 (TOTP), RFC 7519 (JWT) y RFC 8725 (buenas prácticas para JWT).
- Banco de México, estructura y dígito de control de la CLABE.
- Ley Federal de Protección de Datos Personales en Posesión de los Particulares (México).
- Herramientas: Python 3, Flask 3.1, PyJWT 2.x, python-dotenv, requests, pytest, Docker, Cisco Packet Tracer 8.x, Graphviz (diagramas), Wazuh (propuesto).
