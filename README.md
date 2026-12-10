# Homelab · NAS Ugreen DXP2800

Servidor doméstico con Docker en un NAS Ugreen DXP2800. Lo uso para aprender administración de sistemas en un entorno real: contenedores, DNS, VPN, redes y monitorización.

## Qué tengo funcionando

| Servicio | Qué hace | Puerto | Carpeta |
|---|---|---|---|
| [AdGuard Home](https://adguard.com/adguard-home/overview.html) | DNS de toda la red de casa con bloqueo de publicidad y rastreadores | 53 (DNS), 3000 (panel) | [`services/red-casa`](services/red-casa) |
| Panel "Red de casa" | Panel propio en Python (FastAPI + SQLite) para ver los dispositivos de la red y su actividad | 8088 | [`services/red-casa`](services/red-casa) |
| [Tailscale](https://tailscale.com) | VPN WireGuard: *exit node* y *subnet router* para entrar a casa desde el móvil | — | [`services/tailscale`](services/tailscale) |
| [n8n](https://n8n.io) | Alertas de la red al móvil y resumen diario | 5678 | [`services/n8n`](services/n8n) |
| [Zabbix 7.0 LTS](https://www.zabbix.com) | Monitorización del NAS, sus contenedores y los servicios, con avisos al móvil | 8089 (web), 10051 (server) | — |

Esquema de red, puertos y decisiones de diseño: [`docs/red.md`](docs/red.md).

## Alertas al móvil

n8n revisa AdGuard Home y el panel cada 5 minutos y me avisa al iPhone (con [ntfy](https://ntfy.sh)) si:

- un dispositivo de casa intenta entrar en una web de malware, phishing o estafa;
- aparece un dispositivo nuevo en la wifi;
- AdGuard o el panel dejan de responder, o la protección se desactiva.

Cada noche a las 22:00 manda un resumen con las consultas, los bloqueos y las amenazas del día. Detalles y flujos: [`docs/alertas.md`](docs/alertas.md) y [`services/n8n/workflows`](services/n8n/workflows).

## Monitorización con Zabbix

Zabbix 7.0 LTS en Docker Compose, con cada pieza en su propio contenedor:

| Contenedor | Imagen | Para qué |
|---|---|---|
| zabbix-db | `postgres:16-alpine` | Base de datos: configuración e histórico (volumen persistente) |
| zabbix-server | `zabbix/zabbix-server-pgsql:alpine-7.0-latest` | Recoge los datos y evalúa los triggers |
| zabbix-web | `zabbix/zabbix-web-nginx-pgsql:alpine-7.0-latest` | Frontend web (puerto 8089) |
| zabbix-agent | `zabbix/zabbix-agent2:alpine-7.0-latest` | Agent 2 en el NAS, con el plugin de Docker |

Qué vigila:

- **Plantillas** "Linux by Zabbix agent" y "Docker by Zabbix agent 2": CPU, RAM, disco, red y cada contenedor, con descubrimiento automático.
- **Trigger propio de disco** en `/volume1` con histéresis: salta al pasar del 85 % y no se da por resuelto hasta bajar del 80 %, para que no esté avisando y desavisando.
- **Comprobaciones web** de AdGuard Home y del panel "Red de casa".
- **Avisos al móvil** con un media type webhook hacia ntfy, tanto cuando hay un problema como cuando se recupera.

El agente monta el socket de Docker y `/volume1` en solo lectura, y la contraseña de fábrica del frontend se cambió en el primer acceso.

## Filtrado DNS

AdGuard Home usa Quad9 y Cloudflare por DNS cifrado (DoH) en paralelo, con DNSSEC y caché optimista, y estas listas:

| Lista | Para qué |
|---|---|
| AdGuard DNS filter | Publicidad y rastreadores |
| HaGeZi DoH/VPN/Proxy bypass | Que nadie se salte el filtro con otro DNS o una VPN |
| HaGeZi Threat Intelligence Feeds | Malware, phishing y estafas (unos 2 millones de dominios) |
| Phishing URL Blocklist | PhishTank y OpenPhish |
| URLHaus | Dominios que reparten malware |
| Scam Blocklist | Estafas |

## El panel "Red de casa"

AdGuard me dice qué dominios consulta cada IP, pero no qué dispositivo es cada IP. El panel lo resuelve:

- Lee la tabla ARP del NAS para relacionar IP y MAC de cada dispositivo.
- Usa los datos de AdGuard Home para mostrar la actividad DNS de cada uno.
- Guarda el histórico en SQLite y lo muestra en una web con contraseña.
- Se puede abrir desde el móvil fuera de casa gracias a Tailscale.

Corre sobre la imagen oficial `python:3.12-slim`: el código se monta como volumen de solo lectura y las dependencias se instalan al arrancar, así que no hay que construir imagen propia.

## Hardware

- **NAS:** Ugreen DXP2800 (2 bahías), Docker sobre UGOS
- **Red:** fibra Digi con router TP-Link XGB430v Pro
- **Acceso remoto:** Tailscale, sin puertos abiertos en el router

## Cómo levantar un servicio

```bash
cd services/red-casa
docker compose up -d
docker compose logs -f
```

Actualizar a la última imagen:

```bash
docker compose pull && docker compose up -d
```

## Seguridad

- Ningún puerto abierto en el router: el acceso desde fuera es solo por Tailscale.
- Credenciales en ficheros `.env` locales, excluidos con `.gitignore`.
- El código del panel se monta en solo lectura dentro del contenedor.
- La familia sabe que el DNS de casa registra las consultas.

## Próximos pasos

- [ ] Volver a levantar Umami (analítica web), Listmonk (newsletters) y Cloudflare Tunnel (publicar servicios con HTTPS)
- [ ] Copias de seguridad automáticas de los volúmenes
- [x] Avisos con n8n cuando un servicio se cae
- [x] Aviso cuando el disco del NAS pase del 85 % (Zabbix)
- [x] Monitorización del NAS y los contenedores con Zabbix
- [ ] Publicar el código del panel en este repositorio
- [ ] Zabbix Agent 2 en el PC con Windows como segundo host

---

Erik Briceño · Técnico en Sistemas Microinformáticos y Redes, estudiante de ASIX · [LinkedIn](https://www.linkedin.com/in/erik-briceno/)
