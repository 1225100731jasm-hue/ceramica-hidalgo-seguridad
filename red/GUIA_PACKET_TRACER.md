# Guía para armar la red en Cisco Packet Tracer

Probado con la sintaxis de Packet Tracer 8.x. Arma la topología, pega los archivos de `packet_tracer/` en el CLI de cada equipo y luego corre las pruebas de la tabla final.

## 1. Equipos que debes colocar

| Equipo PT | Nombre | Uso |
|---|---|---|
| Router 2911 | R1-GATEWAY | Gateway, ACL, NAT, DHCP |
| Router 2911 | ISP | Simula Internet |
| Switch 2960-24TT | SW-OFICINA | Oficina, servidores, Wi-Fi |
| Switch 2960-24TT | SW-PLANTA | Supervisión y PLC (switch separado) |
| Switch 2960 (genérico) | SW-INTERNET | Une ISP con servidores de Internet |
| PC | PC-TI | Persona de TI (IP fija) |
| PC | PC-JEFE-PRODUCCION | Único de oficina que ve la HMI (IP fija) |
| PC (x2) | PC-OFICINA-1, PC-OFICINA-2 | Representan las 12 PCs (DHCP) |
| Server | NAS | Catálogos, contratos, fórmulas |
| Server | SRV-SIEM | Wazuh / syslog |
| PC o Laptop | VISITANTE | Wi-Fi visitantes (se puede conectar por cable al puerto del AP para simplificar) |
| PC o Laptop | CELULAR-PERSONAL | Wi-Fi de personal |
| Server | PC-SUPERVISION | Se usa *Server* para poder activar HTTPS (simula la HMI web) |
| Server (x3) | PLC-HORNO-1/2/3 | Representan los PLC |
| Server | SRV-INTERNET | 8.8.8.8 DNS/HTTP/HTTPS |
| Server | SRV-FABRICANTE | 8.8.8.50 HTTPS |

Opcional: en lugar de cable para VISITANTE y CELULAR-PERSONAL, usa dos *AccessPoint-PT* en Fa0/15 y Fa0/16 con SSID distintos y WPA2-PSK, y laptops con tarjeta inalámbrica.

## 2. Cableado

| Origen | Puerto | Destino | Puerto |
|---|---|---|---|
| R1-GATEWAY | G0/0 | ISP | G0/0 |
| R1-GATEWAY | G0/1 | SW-OFICINA | G0/1 |
| SW-OFICINA | G0/2 | SW-PLANTA | G0/1 |
| ISP | G0/1 | SW-INTERNET | Fa0/1 |
| SW-INTERNET | Fa0/2, Fa0/3 | SRV-INTERNET, SRV-FABRICANTE | Fa0 |
| SW-OFICINA | Fa0/1 | PC-TI | Fa0 |
| SW-OFICINA | Fa0/2 | PC-JEFE-PRODUCCION | Fa0 |
| SW-OFICINA | Fa0/3, Fa0/4 | PC-OFICINA-1, PC-OFICINA-2 | Fa0 |
| SW-OFICINA | Fa0/13 | NAS | Fa0 |
| SW-OFICINA | Fa0/14 | SRV-SIEM | Fa0 |
| SW-OFICINA | Fa0/15 | VISITANTE (o AP visitantes) | Fa0 |
| SW-OFICINA | Fa0/16 | CELULAR-PERSONAL (o AP personal) | Fa0 |
| SW-PLANTA | Fa0/1 | PC-SUPERVISION | Fa0 |
| SW-PLANTA | Fa0/2-4 | PLC-HORNO-1/2/3 | Fa0 |

## 3. Direccionamiento

| VLAN | Nombre | Red | Gateway | Equipos (IP fija) |
|---|---|---|---|---|
| 10 | OFICINA | 192.168.10.0/24 | .1 | PC-TI .2, PC-JEFE-PRODUCCION .20; el resto por DHCP (.50 en adelante) |
| 20 | SERVIDORES | 192.168.20.0/24 | .1 | NAS .10, SRV-SIEM .20 |
| 30 | VISITANTES | 192.168.30.0/24 | .1 | DHCP |
| 40 | WIFI-PERSONAL | 192.168.40.0/24 | .1 | DHCP |
| 50 | SUPERVISION | 192.168.50.0/24 | .1 | PC-SUPERVISION .10 |
| 60 | PLC-HORNOS | 192.168.60.0/24 | .1 | PLC-HORNO-1 .11, -2 .12, -3 .13 |
| 99 | GESTION | 192.168.99.0/24 | .1 | SW-OFICINA .2, SW-PLANTA .3 |
| 998 | PARKING | — | — | Puertos sin uso (apagados) |
| 999 | NATIVA | — | — | VLAN nativa de troncales, sin equipos |
| WAN | — | 200.10.10.0/30 | — | R1 .2, ISP .1 |

DNS en todos los equipos con IP fija: 8.8.8.8.

## 4. Orden de configuración

1. Coloca y cablea todo.
2. En cada switch y router: pestaña **CLI** → pega el archivo correspondiente (`02_SW-OFICINA.txt`, `03_SW-PLANTA.txt`, `01_R1-GATEWAY.txt`, `04_ISP.txt`). Antes de pegar, cambia los `<CAMBIAR_...>` por contraseñas propias de al menos 12 caracteres.
   - Si Packet Tracer no acepta `crypto key generate rsa general-keys modulus 2048`, escribe `crypto key generate rsa` y responde `2048` (o `1024` en versiones viejas).
3. Configura las IP fijas en cada PC/servidor (Desktop → IP Configuration) y pon en DHCP las PCs de oficina genéricas, VISITANTE y CELULAR-PERSONAL.
4. En los servidores activa servicios: NAS → HTTP/HTTPS; PC-SUPERVISION → HTTPS; SRV-INTERNET → DNS, HTTP, HTTPS; SRV-FABRICANTE → HTTPS.
5. Espera ~30 s a que converja STP y haz las pruebas. Guarda capturas de pantalla de cada una: son tu evidencia.

## 5. Pruebas de conectividad (evidencia de la Fase 3)

Ejecuta desde *Desktop → Command Prompt* (ping) o *Desktop → Web Browser* (http/https). Para SSH: `ssh -l admin_ti 192.168.99.2`.

| # | Desde | Hacia | Comando | Resultado esperado | Por qué |
|---|---|---|---|---|---|
| 1 | PC-OFICINA-1 | NAS 192.168.20.10 | `ping 192.168.20.10` | ✅ Responde | Flujo de negocio permitido |
| 2 | PC-OFICINA-1 | PLC 192.168.60.11 | `ping 192.168.60.11` | ❌ Inalcanzable | Oficina nunca llega a los PLC |
| 3 | PC-OFICINA-1 | PC-SUPERVISION 192.168.50.10 | `ping 192.168.50.10` | ❌ | Solo el jefe de producción ve la HMI |
| 4 | PC-JEFE-PRODUCCION | PC-SUPERVISION | `ping` y navegador `https://192.168.50.10` | ✅ | Excepción justificada y mínima |
| 5 | PC-OFICINA-1 | Internet 8.8.8.8 | `ping 8.8.8.8` y `http://8.8.8.8` | ✅ | ERP y tienda en la nube |
| 6 | VISITANTE | NAS 192.168.20.10 | `ping 192.168.20.10` | ❌ | Visitantes aislados |
| 7 | VISITANTE | PC-OFICINA-1 | `ping <IP de la PC>` | ❌ | Visitantes aislados |
| 8 | VISITANTE | Internet | `http://8.8.8.8` | ✅ | Solo navegación |
| 9 | PC-SUPERVISION | PLC-HORNO-1 | `ping 192.168.60.11` | ✅ | La supervisión sí controla los hornos |
| 10 | PC-SUPERVISION | Internet 8.8.8.8 | `ping 8.8.8.8` | ❌ | No navega en Internet |
| 11 | PC-SUPERVISION | Fabricante | navegador `https://8.8.8.50` | ✅ | Único canal de soporte remoto |
| 12 | PLC-HORNO-1 | Internet 8.8.8.8 | `ping 8.8.8.8` | ❌ | PLC sin Internet ni NAT |
| 13 | PLC-HORNO-1 | NAS | `ping 192.168.20.10` | ❌ | PLC no inicia conexiones |
| 14 | PC-SUPERVISION | NAS | `ping 192.168.20.10` | ✅ | Respaldo de curvas de cocción |
| 15 | PC-TI | SW-OFICINA | `ssh -l admin_ti 192.168.99.2` | ✅ | Gestión solo desde TI |
| 16 | PC-OFICINA-1 | SW-OFICINA | `ssh -l admin_ti 192.168.99.2` | ❌ | ACL de gestión |
| 17 | PC-TI | R1 | `telnet 192.168.99.1` | ❌ | Telnet deshabilitado |
| 18 | CELULAR-PERSONAL | NAS | `ping 192.168.20.10` | ❌ | Dispositivos personales aislados |
| 19 | Conectar una laptop extra en Fa0/2 de SW-PLANTA (en lugar del PLC) | — | — | ❌ Puerto pasa a *err-disabled* | Port-security, 1 MAC por puerto |

Comandos de verificación en R1 para la evidencia:

```
show ip interface brief
show access-lists            ! los contadores "matches" prueban qué regla actuó
show ip nat translations
show ip dhcp binding
```

En los switches:

```
show vlan brief
show interfaces trunk
show port-security interface fa0/2
show ip dhcp snooping
```

> **Captura clave para la defensa:** después de la prueba 2, ejecuta `show access-lists ACL_OFICINA_IN` y señala el contador de la regla `deny ip 192.168.10.0 0.0.0.255 192.168.0.0 0.0.255.255`.

## 6. Limitaciones del simulador

- Packet Tracer no simula Modbus/TCP, VPN de acceso remoto ni un firewall de nueva generación con inspección de estado; por eso las reglas usan `established` (ACL sin estado). En la implementación real se recomienda un firewall UTM (pfSense/OPNsense o FortiGate) con las mismas zonas.
- La VPN de vendedores (WireGuard con 2FA) y el broker del fabricante se describen en el documento del proyecto y se representan en el simulador como el flujo HTTPS saliente a 8.8.8.50.
