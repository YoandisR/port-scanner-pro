# 🔍 Escáner de Puertos Profesional v3.3

**Herramienta avanzada de escaneo de puertos con detección de servicios y fingerprinting**

![Python](https://img.shields.io/badge/Python-3.6+-blue.svg)
![License](https://img.shields.io/badge/License-MIT-green.svg)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey.svg)

## 📋 Características

- ⚡ **Escaneo multi-hilo** para máximo rendimiento
- 🔍 **Service Fingerprinting** avanzado similar a Nmap
- 🎯 **Detección de servicios y versiones** automática
- 📊 **Interfaz visual** con reloj de progreso en tiempo real
- 🌐 **Soporte múltiples objetivos**: IPs, rangos, CIDR, dominios
- 📤 **Exportación**: JSON, CSV, TXT
- 🖥️ **Detección de SO** basada en TTL
- 🏷️ **Captura de banners** de servicios
- 🔐 **SSL/TLS fingerprinting** para servicios HTTPS

## 🚀 Instalación

```bash
git clone https://github.com/YoandisR/port-scanner-pro.git
cd port-scanner-pro
chmod +x port_scanner.py
```

## 📖 Uso Básico

### Escaneo simple
```bash
python3 port_scanner.py 192.168.1.1
```

### Escaneo con detección de servicios
```bash
python3 port_scanner.py 192.168.1.1 --service-detection
```

### Escaneo de puertos específicos
```bash
python3 port_scanner.py scanme.nmap.org -p "80,443,22,21"
```

### Escaneo de red completa
```bash
python3 port_scanner.py 192.168.1.0/24 --common --threads 200
```

## 🎛️ Opciones Avanzadas

### Tipos de Escaneo
- `--scan-type tcp` - Escaneo TCP (por defecto)
- `--scan-type udp` - Escaneo UDP
- `--scan-type syn` - Escaneo SYN (requiere root)

### Selección de Puertos
- `--common` - 350+ puertos comunes categorizados
- `--top` - Top 1000 puertos más utilizados
- `--all` - Todos los puertos (1-65535)
- `--categories web database ssh` - Categorías específicas

### Detección Avanzada
- `--service-detection` - Activar fingerprinting de servicios
- `--banner` - Capturar banners de servicios
- `--os-detect` - Detectar sistema operativo

### Rendimiento
- `--threads 500` - Número de hilos concurrentes
- `--timeout 2.0` - Timeout por conexión
- `--fingerprint-timeout 5.0` - Timeout para fingerprinting

## 📊 Ejemplos de Uso

### 1. Auditoría completa de red
```bash
python3 port_scanner.py 10.0.0.0/16 \
  --service-detection \
  --banner \
  --categories web database remote_access \
  --threads 300 \
  --output auditoria_completa.json
```

### 2. Escaneo sigiloso
```bash
sudo python3 port_scanner.py target.com \
  --scan-type syn \
  --timeout 0.5 \
  --threads 50
```

### 3. Análisis de servicios web
```bash
python3 port_scanner.py empresa.com \
  --categories web \
  --service-detection \
  --banner \
  --output servicios_web.csv \
  --format csv
```

## 🔧 Service Fingerprinting

El escáner incluye detección avanzada para:

### Servidores Web
- Apache, Nginx, IIS, Lighttpd
- Detección de versiones específicas
- Análisis de certificados SSL/TLS

### Bases de Datos
- MySQL, PostgreSQL, MongoDB
- Redis, Oracle, SQL Server
- Detección de versiones y configuraciones

### Servicios de Red
- SSH (OpenSSH, Dropbear)
- FTP (vsftpd, ProFTPD, FileZilla)
- SMTP (Postfix, Sendmail, Exchange)
- DNS, SNMP, SMB/NetBIOS

### Acceso Remoto
- RDP, VNC, Telnet
- Servicios VPN

## 📁 Categorías de Puertos

| Categoría | Descripción | Puertos |
|-----------|-------------|---------|
| `web` | Servicios HTTP/HTTPS | 80, 443, 8080, 8443... |
| `database` | Bases de datos | 3306, 5432, 1521, 27017... |
| `ssh_remote` | Acceso remoto SSH/Telnet | 22, 23, 2222... |
| `mail` | Servicios de correo | 25, 110, 143, 993... |
| `ftp` | Servicios FTP | 21, 990, 989... |
| `dns` | Servicios DNS | 53, 853... |
| `vpn_tunnel` | VPN y túneles | 1723, 1701, 1194... |
| `monitoring` | Monitoreo y logs | 161, 162, 514... |

## 📤 Formatos de Exportación

### JSON (Detallado)
```json
{
  "scan_time": "2025-08-06T10:30:00",
  "open_ports": {...},
  "service_versions": {...},
  "service_products": {...},
  "ssl_info": {...}
}
```

### CSV (Tabular)
```csv
IP,Port,Protocol,Service,Version,Product,Confidence,Banner
192.168.1.1,80,tcp,Apache,2.4.41,Apache HTTP Server,95,Apache/2.4.41...
```

## 🎨 Interfaz Visual

El escáner incluye una interfaz visual con:
- ⏰ Reloj digital de progreso
- 📊 Barra de progreso en tiempo real
- ⏱️ Cálculo de ETA
- 🔍 Visualización de puertos encontrados en vivo

## 📋 Requisitos

- Python 3.6+
- Módulos estándar de Python (no requiere instalación adicional)
- Privilegios de root para escaneo SYN (opcional)

## ⚠️ Uso Responsable

Esta herramienta debe usarse únicamente en:
- ✅ Redes y sistemas propios
- ✅ Auditorías autorizadas
- ✅ Pentesting con permisos explícitos
- ✅ Investigación y educación

**No usar para actividades maliciosas o no autorizadas.**

## 🐛 Reporte de Bugs

Si encuentras algún problema, por favor abre un issue en GitHub incluyendo:
- Comando ejecutado
- Salida del error
- Sistema operativo
- Versión de Python

## 👨‍💻 Autor

**Yoandis Rodriguez**
- 📧 Email: curvadigital0@gmail.com  
- 📱 Teléfono: 737-437-0336
- 🌐 GitHub: [@YoandisR](https://github.com/YoandisR)

## 📝 Licencia

Este proyecto está bajo la Licencia MIT - ver el archivo [LICENSE](LICENSE) para más detalles.

---

⭐ **¡Si te gusta este proyecto, dale una estrella!** ⭐
