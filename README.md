# NetMon — Plataforma distribuida de monitoreo y administración de infraestructura de red

Proyecto final (Python 3.8+ · **solo biblioteca estándar**, no requiere `pip install`).
Integra HTTP, FTP, SNMP, SMTP y DNS mediante sockets, con dos modalidades de servidor
(A: hilos + sockets bloqueantes · B: `select()` + sockets no bloqueantes).

## Estructura

```
netmon_platform/
├── run_platform.py          Gestor Principal (arranca A en :8080 y B en :8081)
├── run_local_lab.py         Levanta FTP, SMTP, DNS y 5 agentes SNMP en esta PC
├── config.json              IPs/puertos/credenciales de los servicios
├── devices.json             Dispositivos registrados al iniciar (por nombre DNS)
├── netmon/
│   ├── manager.py           Gestor Principal: crea/conecta/arranca/detiene todo
│   ├── registry.py          Registro central (dispositivos, estado, incidentes, reportes, stats)
│   ├── sync.py              ReadWriteLock, LimitedSlots (BoundedSemaphore), AtomicCounter
│   ├── events.py            IncidentBus (Condition, productor/consumidor)
│   ├── monitor.py           Monitoreo SNMP periódico y bajo demanda + condiciones anormales
│   ├── incidents.py         Flujo integrado: SMTP + reporte + FTP
│   ├── reports.py           Formato de reportes
│   ├── protocols/
│   │   ├── http_proto.py    Analizador HTTP incremental y respuestas (sockets)
│   │   ├── ftp_client.py    Cliente FTP propio (control + datos PASV), sin ftplib
│   │   ├── ber.py           Codificación BER/ASN.1 de SNMP
│   │   ├── snmp_client.py   Cliente SNMPv2c (Get, GetNext, walk) sobre UDP
│   │   ├── smtp_notifier.py Notificaciones con smtplib + captura del diálogo
│   │   ├── dns_wire.py      Formato de mensajes DNS (RFC 1035)
│   │   └── dns_resolver.py  Resolvedor A/AAAA/MX/CNAME/TXT con caché, reintentos y TCP
│   ├── servers/
│   │   ├── app.py           Rutas y manejadores HTTP (compartidos por A y B)
│   │   ├── server_threaded.py  MODALIDAD A
│   │   └── server_select.py    MODALIDAD B
│   └── web/index.html       Panel web servido por el servidor propio
├── lab_services/            Servicios de laboratorio (FTP, SMTP, DNS, agente SNMP, zone.json)
├── clients/                 admin_cli (HTTP persistente), ftp_cli, dns_cli, snmp_cli, http_client
├── tests/scenarios.py       Los 10 escenarios obligatorios (genera evidence/)
├── tests/sync_demo.py       Demostración: qué pasa SIN las primitivas de sincronización
├── tools/check_env.py       Diagnóstico de IPs, puertos y conectividad
└── evidence/                Evidencias de una ejecución de referencia (localhost)
```

## Inicio rápido (una sola PC)

```bash
python run_local_lab.py          # terminal 1: FTP :2121, SMTP :2525, DNS :5353, SNMP :16101-16105
python run_platform.py           # terminal 2: Gestor Principal (A :8080, B :8081)
# navegador: http://127.0.0.1:8080/
python tests/scenarios.py        # terminal 3: 10 escenarios -> evidence/
```

## En el laboratorio (varias PCs)

1. En cada PC: `ipconfig` (Windows) o `ip -4 a` (Linux) y anote la IP.
2. **PC de servicios**: `python run_local_lab.py` (o cada servicio por separado). Edite
   `lab_services/zone.json` con las IPs reales de cada equipo.
3. **PCs monitoreadas**: `python lab_services/snmp_agent.py --ports 16101 --names pc-07`
   (o snmpd / servicio SNMP de Windows en el puerto 161).
4. **PC servidor**: edite `config.json` (IPs de FTP, SMTP, DNS) y `devices.json`, y ejecute
   `python run_platform.py`.
5. **PCs cliente**: `python clients/admin_cli.py --host <IP-servidor>` o el navegador, y
   `python tests/scenarios.py --host <IP-servidor>`.
6. `python tools/check_env.py --platform <IP-servidor>` verifica todo.

Firewall (abrir puertos de entrada):
- Windows (PowerShell como administrador):
  `New-NetFirewallRule -DisplayName NetMon-TCP -Direction Inbound -Protocol TCP -LocalPort 8080,8081,2121,2525,30000-30100 -Action Allow`
  `New-NetFirewallRule -DisplayName NetMon-UDP -Direction Inbound -Protocol UDP -LocalPort 5353,16101-16105,17101-17105 -Action Allow`
- Linux (ufw): `sudo ufw allow 8080:8081/tcp; sudo ufw allow 2121,2525/tcp; sudo ufw allow 30000:30100/tcp; sudo ufw allow 5353/udp; sudo ufw allow 16101:17105/udp`

El documento técnico (`Documento_Tecnico_NetMon.docx`) contiene la arquitectura, los
protocolos, las instrucciones completas y la guía de defensa.
