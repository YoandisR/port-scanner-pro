#!/usr/bin/env python3
"""
🔍 ESCÁNER DE PUERTOS PROFESIONAL v3.3 - CON SERVICE FINGERPRINTING
================================================================
Versión con detección avanzada de servicios y versiones integrada
"""

import time
import socket
import argparse
import json
import csv
import ipaddress
import threading
import ssl
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import sys
import os
import re
import struct
import select
import random
import platform

# =============================================================================
# MÓDULO DE INTERFAZ DE USUARIO Y VISUALIZACIÓN
# =============================================================================

class Colors:
    """Clase para manejar los códigos de color ANSI."""
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    CYAN = '\033[96m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    WHITE = '\033[97m'
    GRAY = '\033[90m'
    END = '\033[0m'
    BOLD = '\033[1m'

# Definición de dígitos en arte ASCII para el reloj de progreso
DIGITS = {
    '0': ["█████", "█   █", "█   █", "█   █", "█████"],
    '1': ["  █  ", " ██  ", "  █  ", "  █  ", "█████"],
    '2': ["█████", "    █", "█████", "█    ", "█████"],
    '3': ["█████", "    █", " ████", "    █", "█████"],
    '4': ["█   █", "█   █", "█████", "    █", "    █"],
    '5': ["█████", "█    ", "█████", "    █", "█████"],
    '6': ["█████", "█    ", "█████", "█   █", "█████"],
    '7': ["█████", "    █", "   █ ", "  █  ", " █   "],
    '8': ["█████", "█   █", "█████", "█   █", "█████"],
    '9': ["█████", "█   █", "█████", "    █", "█████"],
}

# Caracteres Unicode para el spinner de animación
SPINNER = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏']

def clear_screen():
    """Limpia la pantalla de la terminal."""
    os.system('clear' if os.name == 'posix' else 'cls')

def draw_clock(percent, spinner_idx):
    """
    Dibuja un reloj digital de progreso con alineación perfecta.
    
    Args:
        percent (int): El porcentaje de progreso (0-100).
        spinner_idx (int): Índice para seleccionar el carácter del spinner.
    """
    percent_str = f"{percent:02d}"
    digit1, digit2 = percent_str[0], percent_str[1]
    
    # Constantes para el ancho exacto, garantizando alineación
    DIGIT_WIDTH = 5
    INTER_DIGIT_SPACE = 1
    SPINNER_AREA = 4
    
    CONTENT_WIDTH = DIGIT_WIDTH * 2 + INTER_DIGIT_SPACE + SPINNER_AREA
    
    clock = f"{Colors.CYAN}╔{'═' * CONTENT_WIDTH}╗{Colors.END}\n"
    
    for i in range(5):
        line = f"{Colors.CYAN}║{Colors.END}"
        line += f"{Colors.GREEN}{DIGITS[digit1][i]:<{DIGIT_WIDTH}}{Colors.END}"
        line += " "
        line += f"{Colors.GREEN}{DIGITS[digit2][i]:<{DIGIT_WIDTH}}{Colors.END}"
        
        if i == 2:
            line += f" {Colors.BLUE}{SPINNER[spinner_idx]}{Colors.END}  "
        else:
            line += "    "
        
        line += f"{Colors.CYAN}║{Colors.END}\n"
        clock += line
    
    clock += f"{Colors.CYAN}╚{'═' * CONTENT_WIDTH}╝{Colors.END}"
    return clock

def format_time(seconds):
    """Formatea segundos en un formato de tiempo legible."""
    if seconds < 60:
        return f"{seconds}s"
    elif seconds < 3600:
        return f"{seconds//60}m {seconds%60}s"
    else:
        return f"{seconds//3600}h {(seconds%3600)//60}m {seconds%60}s"

def calculate_eta(stats, elapsed):
    """Calcula el tiempo estimado de finalización (ETA)."""
    if stats.current_task < 10 or elapsed < 1 or stats.total_tasks == 0:
        return "calculando..."
    
    completed = stats.current_task
    remaining = stats.total_tasks - completed
    avg_time = elapsed / completed
    
    return int(avg_time * remaining)

def show_progress_interface(stats, spinner_idx, elapsed, eta, start_time):
    """Muestra la interfaz de progreso en la terminal."""
    if stats.total_tasks == 0:
        percent = 0
    else:
        percent = min(100, int(stats.current_task * 100 / stats.total_tasks))
    
    print("\033[H\033[J", end="") # Limpia la pantalla
    
    print(draw_clock(percent, spinner_idx % len(SPINNER)))
    
    progress_width = 40
    filled = int(progress_width * percent / 100)
    bar = f"{Colors.GREEN}{'█' * filled}{Colors.GRAY}{'░' * (progress_width - filled)}{Colors.END}"
    
    elapsed_str = format_time(int(elapsed))
    eta_str = format_time(int(eta)) if isinstance(eta, (int, float)) else eta
    
    print(f"\n{Colors.YELLOW}┌─ PROGRESO ─────────────────────────────────────────┐{Colors.END}")
    print(f"{Colors.YELLOW}│{Colors.END} {bar} {percent:3d}% {Colors.YELLOW}│{Colors.END}")
    print(f"{Colors.YELLOW}│{Colors.END} Tiempo: {Colors.WHITE}{elapsed_str:>8}{Colors.END} │ ETA: {Colors.WHITE}{eta_str:>8}{Colors.END} {Colors.YELLOW}│{Colors.END}")
    print(f"{Colors.YELLOW}│{Colors.END} Escaneando: {Colors.MAGENTA}{stats.current_ip:>15}:{stats.current_port:<5}{Colors.END} {Colors.YELLOW}│{Colors.END}")
    print(f"{Colors.YELLOW}│{Colors.END} Encontrados: {Colors.GREEN}{stats.total_found:>3}{Colors.END} │ Errores: {Colors.RED}{stats.scan_errors:>3}{Colors.END} {Colors.YELLOW}│{Colors.END}")
    print(f"{Colors.YELLOW}└─────────────────────────────────────────────────────┘{Colors.END}")
    
    if stats.open_ports:
        print(f"\n{Colors.GREEN}🔍 ÚLTIMOS PUERTOS ENCONTRADOS:{Colors.END}")
        for key in list(stats.open_ports.keys())[-3:]:
            data = stats.open_ports[key]
            ports_str = ",".join(map(str, sorted(data['ports'])[-5:]))
            print(f" {Colors.CYAN}🎯 {data['ip']}:{Colors.END} {Colors.GREEN}{ports_str}{Colors.END}")

def print_color(text, color):
    """Imprime texto con color."""
    print(f"{color}{text}{Colors.END}")

def print_banner():
    """Muestra el banner de bienvenida del escáner."""
    banner = f"""
{Colors.CYAN}╔════════════════════════════════════════════════════════════════╗
║ {Colors.WHITE}{Colors.BOLD}██████ ██████ ██████ ███████ ██████ █████ ███ ██{Colors.END}{Colors.CYAN} ║
║ {Colors.WHITE}{Colors.BOLD}██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ████ ██{Colors.END}{Colors.CYAN} ║
║ {Colors.WHITE}{Colors.BOLD}██████ ██████ ██ ██ ███████ ██ ███████ ██ ██ ██{Colors.END}{Colors.CYAN} ║
║ {Colors.WHITE}{Colors.BOLD}██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██ ██{Colors.END}{Colors.CYAN} ║
║ {Colors.WHITE}{Colors.BOLD}██ ██ ██ ██████ ███████ ██████ ██ ██ ██ ████{Colors.END}{Colors.CYAN} ║
║ {Colors.YELLOW}🔍 ESCÁNER PROFESIONAL v3.3 - SERVICE FINGERPRINTING 🔍{Colors.END}{Colors.CYAN} ║
║ {Colors.WHITE}👨‍💻 Desarrollado por: Yoandis Rodriguez{Colors.END}{Colors.CYAN} ║
║ {Colors.WHITE}📧 Email: curvadigital0@gmail.com{Colors.END}{Colors.CYAN} ║
║ {Colors.WHITE}📱 Teléfono: 737-437-0336{Colors.END}{Colors.CYAN} ║
╚════════════════════════════════════════════════════════════════╝{Colors.END}
"""
    print(banner)

# =============================================================================
# MÓDULO DE DETECCIÓN AVANZADA DE SERVICIOS Y VERSIONES
# =============================================================================

class ServiceFingerprinter:
    """
    Clase para detección avanzada de servicios y versiones mediante sondas específicas.
    Similar a las capacidades de service detection de Nmap.
    """
    
    def __init__(self, timeout=3.0):
        self.timeout = timeout
        self.service_signatures = self._load_signatures()
        self.probe_definitions = self._load_probes()
    
    def _load_probes(self):
        """Define las sondas para diferentes servicios"""
        return {
            # HTTP/HTTPS
            80: [
                ("GET", "GET / HTTP/1.1\r\nHost: {target}\r\nUser-Agent: ServiceScanner/1.0\r\n\r\n"),
                ("OPTIONS", "OPTIONS / HTTP/1.1\r\nHost: {target}\r\n\r\n"),
                ("HEAD", "HEAD / HTTP/1.1\r\nHost: {target}\r\n\r\n")
            ],
            443: [("HTTPS_HELLO", "")],  # SSL handshake especial
            8080: [("GET", "GET / HTTP/1.1\r\nHost: {target}:8080\r\n\r\n")],
            8443: [("HTTPS_HELLO", "")],
            
            # SSH
            22: [("SSH_BANNER", "SSH-2.0-ServiceScanner\r\n")],
            2222: [("SSH_BANNER", "SSH-2.0-ServiceScanner\r\n")],
            
            # FTP
            21: [
                ("FTP_HELP", "HELP\r\n"),
                ("FTP_USER", "USER anonymous\r\n"),
                ("FTP_SYST", "SYST\r\n")
            ],
            
            # SMTP
            25: [
                ("SMTP_EHLO", "EHLO scanner.local\r\n"),
                ("SMTP_HELP", "HELP\r\n")
            ],
            587: [("SMTP_EHLO", "EHLO scanner.local\r\n")],
            
            # DNS
            53: [("DNS_QUERY", self._create_dns_query())],
            
            # Databases
            3306: [("MYSQL_HANDSHAKE", "")],  # MySQL responde automáticamente
            5432: [("POSTGRES_STARTUP", self._create_postgres_startup())],
            1521: [("ORACLE_TNS", self._create_oracle_tns())],
            1433: [("MSSQL_PRELOGIN", self._create_mssql_prelogin())],
            6379: [("REDIS_INFO", "INFO server\r\n")],
            27017: [("MONGODB_HELLO", self._create_mongodb_hello())],
            
            # Remote Access
            3389: [("RDP_HANDSHAKE", self._create_rdp_handshake())],
            5900: [("VNC_HANDSHAKE", "RFB 003.008\n")],
            
            # SMB/NetBIOS
            445: [("SMB_NEGOTIATE", self._create_smb_negotiate())],
            139: [("NETBIOS_SESSION", self._create_netbios_session())],
            
            # SNMP
            161: [("SNMP_GET", self._create_snmp_get())],
            
            # Telnet
            23: [("TELNET_OPTIONS", "\xff\xfb\x03\xff\xfb\x01")],
            
            # Default probe para puertos desconocidos
            "default": [
                ("NULL", ""),
                ("GET_HTTP", "GET / HTTP/1.0\r\n\r\n"),
                ("HELP", "HELP\r\n"),
                ("INFO", "INFO\r\n")
            ]
        }
    
    def _load_signatures(self):
        """Define las firmas para identificar servicios y versiones"""
        return {
            # HTTP Servers
            'apache': [
                (re.compile(r'Server:\s*Apache[/\s]+([0-9.]+)', re.I), 'Apache', 1),
                (re.compile(r'Server:\s*Apache', re.I), 'Apache', None)
            ],
            'nginx': [
                (re.compile(r'Server:\s*nginx[/\s]+([0-9.]+)', re.I), 'Nginx', 1),
                (re.compile(r'Server:\s*nginx', re.I), 'Nginx', None)
            ],
            'iis': [
                (re.compile(r'Server:\s*Microsoft-IIS[/\s]+([0-9.]+)', re.I), 'IIS', 1),
                (re.compile(r'Server:\s*Microsoft-IIS', re.I), 'IIS', None)
            ],
            'lighttpd': [
                (re.compile(r'Server:\s*lighttpd[/\s]+([0-9.]+)', re.I), 'Lighttpd', 1)
            ],
            
            # SSH Servers
            'openssh': [
                (re.compile(r'SSH-[0-9.]+-OpenSSH[_\s]+([0-9.p]+)', re.I), 'OpenSSH', 1),
                (re.compile(r'SSH-[0-9.]+-OpenSSH', re.I), 'OpenSSH', None)
            ],
            'dropbear': [
                (re.compile(r'SSH-[0-9.]+-dropbear[_\s]+([0-9.]+)', re.I), 'Dropbear SSH', 1)
            ],
            
            # FTP Servers
            'vsftpd': [
                (re.compile(r'220.*vsFTPd\s+([0-9.]+)', re.I), 'vsftpd', 1),
                (re.compile(r'220.*vsFTPd', re.I), 'vsftpd', None)
            ],
            'proftpd': [
                (re.compile(r'220.*ProFTPD\s+([0-9.]+)', re.I), 'ProFTPD', 1)
            ],
            'filezilla': [
                (re.compile(r'220.*FileZilla Server\s+([0-9.]+)', re.I), 'FileZilla Server', 1)
            ],
            
            # Database Servers
            'mysql': [
                (re.compile(r'[\x00-\x20]*([0-9.]+)-.*mysql', re.I), 'MySQL', 1),
                (re.compile(r'mysql', re.I), 'MySQL', None)
            ],
            'postgresql': [
                (re.compile(r'PostgreSQL\s+([0-9.]+)', re.I), 'PostgreSQL', 1),
                (re.compile(r'postgresql', re.I), 'PostgreSQL', None)
            ],
            'redis': [
                (re.compile(r'redis_version:([0-9.]+)', re.I), 'Redis', 1),
                (re.compile(r'redis', re.I), 'Redis', None)
            ],
            
            # SMTP Servers
            'postfix': [
                (re.compile(r'220.*Postfix', re.I), 'Postfix', None)
            ],
            'sendmail': [
                (re.compile(r'220.*Sendmail\s+([0-9.]+)', re.I), 'Sendmail', 1)
            ],
            'exchange': [
                (re.compile(r'220.*Microsoft ESMTP MAIL Service.*Version:\s*([0-9.]+)', re.I), 'Exchange', 1),
                (re.compile(r'220.*Microsoft ESMTP', re.I), 'Exchange', None)
            ]
        }
    
    def detect_service(self, target_ip, port):
        """
        Detecta el servicio y versión en un puerto específico
        
        Returns:
            dict: {'service': str, 'version': str, 'details': dict}
        """
        result = {
            'service': 'unknown',
            'version': '',
            'product': '',
            'details': {},
            'confidence': 0
        }
        
        try:
            # Obtener sondas para este puerto
            probes = self.probe_definitions.get(port, self.probe_definitions.get("default", []))
            
            for probe_name, probe_data in probes:
                response = self._send_probe(target_ip, port, probe_name, probe_data)
                if response:
                    service_info = self._analyze_response(response, port)
                    if service_info['confidence'] > result['confidence']:
                        result.update(service_info)
            
            # Si no se detectó nada específico, intentar detección genérica
            if result['service'] == 'unknown':
                result = self._generic_service_detection(target_ip, port)
            
        except Exception as e:
            result['details']['error'] = str(e)
        
        return result
    
    def _send_probe(self, target_ip, port, probe_name, probe_data):
        """Envía una sonda específica y retorna la respuesta"""
        try:
            if probe_name == "HTTPS_HELLO":
                return self._ssl_handshake(target_ip, port)
            
            # Formatear la sonda con el target si es necesario
            if isinstance(probe_data, str) and "{target}" in probe_data:
                probe_data = probe_data.format(target=target_ip)
            
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((target_ip, port))
            
            if probe_data:
                if isinstance(probe_data, str):
                    sock.send(probe_data.encode('utf-8', errors='ignore'))
                else:
                    sock.send(probe_data)
            
            # Leer respuesta con timeout
            response = b""
            start_time = time.time()
            
            while time.time() - start_time < self.timeout:
                try:
                    chunk = sock.recv(4096)
                    if not chunk:
                        break
                    response += chunk
                    if len(response) > 8192:  # Limitar tamaño de respuesta
                        break
                except socket.timeout:
                    break
            
            sock.close()
            return response.decode('utf-8', errors='ignore')
            
        except Exception:
            return None
    
    def _ssl_handshake(self, target_ip, port):
        """Realiza handshake SSL para obtener información del certificado"""
        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            
            with socket.create_connection((target_ip, port), timeout=self.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=target_ip) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    
                    return {
                        'cert': cert,
                        'cipher': cipher,
                        'protocol': ssock.version()
                    }
        except Exception:
            return None
    
    def _analyze_response(self, response, port):
        """Analiza la respuesta para identificar servicio y versión"""
        result = {
            'service': 'unknown',
            'version': '',
            'product': '',
            'details': {},
            'confidence': 0
        }
        
        if isinstance(response, dict):  # SSL response
            result['service'] = 'https'
            result['product'] = 'SSL/TLS'
            result['details'] = response
            result['confidence'] = 90
            return result
        
        if not response or not isinstance(response, str):
            return result
        
        # Buscar coincidencias en las firmas
        for service_family, signatures in self.service_signatures.items():
            for pattern, service_name, version_group in signatures:
                match = pattern.search(response)
                if match:
                    result['service'] = service_name.lower()
                    result['product'] = service_name
                    if version_group and len(match.groups()) >= version_group:
                        result['version'] = match.group(version_group)
                    result['details']['banner'] = response[:200]
                    result['confidence'] = 85
                    break
            
            if result['confidence'] > 0:
                break
        
        # Detección específica por puerto si no se encontró nada
        if result['confidence'] == 0:
            port_services = {
                80: 'http', 443: 'https', 22: 'ssh', 21: 'ftp',
                25: 'smtp', 53: 'dns', 3306: 'mysql', 5432: 'postgresql',
                3389: 'rdp', 5900: 'vnc', 445: 'smb', 139: 'netbios',
                161: 'snmp', 23: 'telnet', 6379: 'redis'
            }
            
            if port in port_services:
                result['service'] = port_services[port]
                result['confidence'] = 50
                result['details']['banner'] = response[:100]
        
        return result
    
    def _generic_service_detection(self, target_ip, port):
        """Detección genérica cuando las sondas específicas fallan"""
        result = {
            'service': 'unknown',
            'version': '',
            'product': '',
            'details': {},
            'confidence': 0
        }
        
        try:
            # Intentar conexión simple y leer banner
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((target_ip, port))
            
            # Esperar banner automático
            banner = sock.recv(1024).decode('utf-8', errors='ignore')
            
            if banner:
                result['details']['banner'] = banner
                result['confidence'] = 30
                
                # Análisis básico del banner
                if 'http' in banner.lower():
                    result['service'] = 'http'
                elif 'ssh' in banner.lower():
                    result['service'] = 'ssh'
                elif 'ftp' in banner.lower():
                    result['service'] = 'ftp'
                elif 'smtp' in banner.lower():
                    result['service'] = 'smtp'
            
            sock.close()
            
        except Exception as e:
            result['details']['error'] = str(e)
        
        return result
    
    # Métodos helper para crear sondas binarias específicas
    def _create_dns_query(self):
        """Crea una consulta DNS básica"""
        query_id = random.randint(1, 65535)
        query = struct.pack('>HHHHHH', query_id, 0x0100, 1, 0, 0, 0)
        query += b'\x07example\x03com\x00'  # example.com
        query += struct.pack('>HH', 1, 1)  # Type A, Class IN
        return query
    
    def _create_postgres_startup(self):
        """Crea un mensaje de startup para PostgreSQL"""
        message = struct.pack('>I', 196608)  # Protocol version 3.0
        message += b'user\x00scanner\x00database\x00template1\x00\x00'
        return struct.pack('>I', len(message) + 4) + message
    
    def _create_oracle_tns(self):
        """Crea un packet TNS para Oracle"""
        tns_packet = (
            b'\x00\x3a\x00\x00\x01\x00\x00\x00\x01\x36\x01\x2c\x00\x00\x08\x00'
            b'\x7f\xff\x86\x0e\x00\x00\x01\x00\x00\x1d\x00\x3a\x00\x00\x00\x00'
            b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00'
            b'\x00\x00\x00\x00\x00'
        )
        return tns_packet
    
    def _create_mssql_prelogin(self):
        """Crea un packet pre-login para SQL Server"""
        return (
            b'\x12\x01\x00\x34\x00\x00\x00\x00\x00\x00\x15\x00\x06\x01\x00\x1b'
            b'\x00\x01\x02\x00\x1c\x00\x0c\x03\x00\x28\x00\x04\xff\x09\x00\x55'
            b'\x16\x00\x00\x02\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
        )
    
    def _create_mongodb_hello(self):
        """Crea un comando hello para MongoDB"""
        message = b'\x3f\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\xd4\x07\x00\x00'
        message += b'\x00\x00\x00\x00admin.$cmd\x00\x01\x00\x00\x00'
        message += b'\x1a\x00\x00\x00\x10hello\x00\x01\x00\x00\x00\x00'
        return message
    
    def _create_rdp_handshake(self):
        """Crea un handshake RDP básico"""
        return (
            b'\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00\x01\x00\x08\x00\x03'
            b'\x00\x00\x00'
        )
    
    def _create_smb_negotiate(self):
        """Crea un SMB negotiate packet"""
        return (
            b'\x00\x00\x00\x85\xff\x53\x4d\x42\x72\x00\x00\x00\x00\x18\x53\xc8'
            b'\x00\x26\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00'
            b'\xff\xff\xff\xfe\x00\x00\x00\x00\x00\x62\x00\x02\x50\x43\x20\x4e'
            b'\x45\x54\x57\x4f\x52\x4b\x20\x50\x52\x4f\x47\x52\x41\x4d\x20\x31'
            b'\x2e\x30\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x31\x2e\x30\x00\x02\x57'
            b'\x69\x6e\x64\x6f\x77\x73\x20\x66\x6f\x72\x20\x57\x6f\x72\x6b\x67'
            b'\x72\x6f\x75\x70\x73\x20\x33\x2e\x31\x61\x00\x02\x4c\x4d\x31\x2e'
            b'\x32\x58\x30\x30\x32\x00\x02\x4c\x41\x4e\x4d\x41\x4e\x32\x2e\x31'
            b'\x00\x02\x4e\x54\x20\x4c\x4d\x20\x30\x2e\x31\x32\x00'
        )
    
    def _create_netbios_session(self):
        """Crea un NetBIOS session request"""
        return (
            b'\x81\x00\x00\x44\x20\x43\x4b\x41\x41\x41\x41\x41\x41\x41\x41\x41'
            b'\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41\x41'
            b'\x41\x41\x00\x20\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41'
            b'\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41\x43\x41'
            b'\x43\x41\x00'
        )
    
    def _create_snmp_get(self):
        """Crea un SNMP GET request"""
        return (
            b'\x30\x26\x02\x01\x00\x04\x06\x70\x75\x62\x6c\x69\x63\xa0\x19\x02'
            b'\x01\x01\x02\x01\x00\x02\x01\x00\x30\x0e\x30\x0c\x06\x08\x2b\x06'
            b'\x01\x02\x01\x01\x01\x00\x05\x00'
        )

# =============================================================================
# MÓDULO DE LÓGICA Y PARSEO
# =============================================================================

PORT_CATEGORIES = {
    'web': [80, 443, 8080, 8443, 8000, 8888, 3000, 9000, 7001, 9080, 9443],
    'ssh_remote': [22, 23, 2222, 2023, 4444],
    'ftp': [21, 20, 990, 989],
    'mail': [25, 110, 143, 993, 995, 587, 465, 109, 2525],
    'dns': [53, 853],
    'database': [3306, 5432, 1521, 1433, 27017, 6379, 5984, 9042, 7000, 7001],
    'remote_access': [3389, 5900, 5901, 5902, 4899, 5800],
    'smb_netbios': [135, 139, 445, 137, 138],
    'vpn_tunnel': [1723, 1701, 500, 4500, 1194],
    'monitoring': [161, 162, 514, 123, 199, 10050, 10051],
    'messaging': [5060, 5061, 5222, 6667, 6697, 8009],
    'security': [8834, 8835, 4443, 9392, 9393],
    'development': [3000, 4000, 5000, 8000, 9000, 3001, 4001, 5001],
    'game_servers': [7777, 7778, 27015, 27016, 25565],
    'iot_devices': [8081, 8082, 9999, 10000, 50000],
    'industrial': [102, 502, 2404, 44818, 47808]
}

ALL_COMMON_PORTS = sorted(list(set(port for category in PORT_CATEGORIES.values() for port in category)))

def parse_targets(target_input, quiet=False):
    """
    Analiza la entrada de objetivos, manejando IPs, rangos, CIDR o dominios.
    Ejemplos: '192.168.1.1', 'scanme.nmap.org', '192.168.1.1-10', '192.168.1.0/24'.
    """
    targets = []
    if ',' in target_input:
        for target in target_input.split(','):
            targets.extend(parse_single_target(target.strip(), quiet))
    else:
        targets = parse_single_target(target_input, quiet)
    return list(set(targets))

def parse_single_target(target, quiet=False):
    """Analiza un único objetivo (IP, rango, CIDR o dominio)."""
    try:
        # Intenta procesar como CIDR
        if '/' in target:
            network = ipaddress.ip_network(target, strict=False)
            return [str(ip) for ip in network.hosts()]
        # Intenta procesar como rango de IP
        elif '-' in target and '.' in target:
            start_ip, end_ip = target.split('-')
            return generate_ip_range(start_ip.strip(), end_ip.strip())
        # Intenta procesar como IP simple
        else:
            ipaddress.ip_address(target)
            return [target]
    except ValueError:
        # Si falla, intenta resolver como nombre de dominio
        try:
            ip = socket.gethostbyname(target)
            if not quiet:
                print_color(f"🌐 Dominio resuelto: {target} → {ip}", Colors.CYAN)
            return [ip]
        except socket.gaierror:
            if not quiet:
                print_color(f"❌ Objetivo inválido: {target}", Colors.RED)
            return []

def generate_ip_range(start_ip, end_ip):
    """Genera una lista de IPs desde un rango de forma eficiente."""
    start = int(ipaddress.IPv4Address(start_ip))
    end = int(ipaddress.IPv4Address(end_ip))
    return [str(ipaddress.IPv4Address(ip)) for ip in range(start, end + 1)]

def validate_ports(ports):
    """Valida y filtra puertos en el rango 1-65535."""
    return [p for p in ports if 1 <= p <= 65535]

def get_port_list(args):
    """Determina la lista de puertos a escanear según los argumentos."""
    ports = []
    if getattr(args, 'all_ports', False):
        ports = list(range(1, 65536))
    elif getattr(args, 'top_ports', False):
        ports = sorted(ALL_COMMON_PORTS[:1000])
    elif getattr(args, 'common_ports', False):
        ports = ALL_COMMON_PORTS
    elif getattr(args, 'categories', None):
        for category in args.categories:
            if category in PORT_CATEGORIES:
                ports.extend(PORT_CATEGORIES[category])
        ports = sorted(list(set(ports)))
    elif getattr(args, 'port_list', None):
        ports = parse_port_list(args.port_list)
    else:
        start_port = getattr(args, 'start_port', 1)
        end_port = getattr(args, 'end_port', 1000)
        ports = list(range(start_port, end_port + 1))
    
    return validate_ports(sorted(list(set(ports))))

def parse_port_list(port_string):
    """Analiza una cadena de puertos (ej: '80,443,8080-8090')."""
    ports = []
    for part in port_string.split(','):
        part = part.strip()
        if '-' in part:
            start, end = map(int, part.split('-'))
            ports.extend(range(start, end + 1))
        else:
            ports.append(int(part))
    return validate_ports(sorted(list(set(ports))))

def chunked_ports(ports, chunk_size=500):
    """Divide la lista de puertos en chunks para mejor rendimiento."""
    for i in range(0, len(ports), chunk_size):
        yield ports[i:i + chunk_size]

# =============================================================================
# MÓDULO DE ESCANEO Y CONCURRENCIA
# =============================================================================

class AdvancedScanStats:
    """Clase para almacenar estadísticas de escaneo de forma segura entre hilos."""
    def __init__(self):
        self.lock = threading.Lock()
        self.open_ports = {}
        self.banners = {}
        self.services = {}
        self.service_versions = {}  # Nueva estructura para versiones
        self.service_products = {}  # Nueva estructura para productos
        self.service_confidence = {}  # Nueva estructura para confianza
        self.os_detections = {}
        self.vulnerabilities = {}
        self.ssl_info = {}
        self.response_times = {}
        self.total_found = 0
        self.scan_errors = 0
        self.current_task = 0
        self.total_tasks = 0
        self.current_ip = ""
        self.current_port = 0

    def add_open_port(self, ip, port, protocol='tcp', banner=None, service=None, response_time=None, os_type=None, 
                     service_name=None, service_version=None, service_product=None, service_confidence=0):
        """Añade un puerto abierto de forma segura con información de servicio."""
        with self.lock:
            key = f"{ip}_{protocol}"
            if key not in self.open_ports:
                self.open_ports[key] = {'ip': ip, 'protocol': protocol, 'ports': []}
            self.open_ports[key]['ports'].append(port)
            self.total_found += 1
            
            # Información básica
            if banner:
                if ip not in self.banners:
                    self.banners[ip] = {}
                self.banners[ip][f"{port}/{protocol}"] = banner
            if service:
                if ip not in self.services:
                    self.services[ip] = {}
                self.services[ip][f"{port}/{protocol}"] = service
            if response_time:
                if ip not in self.response_times:
                    self.response_times[ip] = {}
                self.response_times[ip][f"{port}/{protocol}"] = response_time
            if os_type:
                if ip not in self.os_detections:
                    self.os_detections[ip] = os_type
            
            # Nueva información de service fingerprinting
            if service_name:
                if ip not in self.services:
                    self.services[ip] = {}
                self.services[ip][f"{port}/{protocol}"] = service_name
            if service_version:
                if ip not in self.service_versions:
                    self.service_versions[ip] = {}
                self.service_versions[ip][f"{port}/{protocol}"] = service_version
            if service_product:
                if ip not in self.service_products:
                    self.service_products[ip] = {}
                self.service_products[ip][f"{port}/{protocol}"] = service_product
            if service_confidence > 0:
                if ip not in self.service_confidence:
                    self.service_confidence[ip] = {}
                self.service_confidence[ip][f"{port}/{protocol}"] = service_confidence

    def update_progress(self, ip, port):
        """Actualiza el progreso del escaneo de forma segura."""
        with self.lock:
            self.current_task += 1
            self.current_ip = ip
            self.current_port = port

    def add_error(self):
        """Incrementa el contador de errores de forma segura."""
        with self.lock:
            self.scan_errors += 1

def get_banner(sock, timeout=0.5):
    """Intenta obtener el banner del servicio."""
    try:
        sock.settimeout(timeout)
        banner = sock.recv(1024).decode(errors='ignore').strip()
        return banner if banner else "Sin banner"
    except:
        return ""

def detect_os(ttl):
    """Detección básica de SO basada en TTL."""
    if ttl <= 64:
        return "Linux/Unix"
    elif ttl <= 128:
        return "Windows"
    else:
        return "Dispositivo de red/Cisco"

def tcp_scan(ip, port, timeout, grab_banner=False, service_detection=False, fingerprint_timeout=3.0):
    """
    Realiza un escaneo de puerto TCP con detección de SO, banners y service fingerprinting.
    Retorna un diccionario con el resultado si el puerto está abierto, o None si no.
    """
    try:
        start_time = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            response_time = (time.perf_counter() - start_time) * 1000
            
            if result == 0:
                banner = ""
                os_type = ""
                
                # Información básica
                basic_result = {
                    'port': port,
                    'state': 'open',
                    'protocol': 'tcp',
                    'response_time': response_time,
                    'banner': banner,
                    'os': os_type,
                    'service_name': 'unknown',
                    'service_product': '',
                    'service_version': '',
                    'service_confidence': 0
                }
                
                if grab_banner:
                    banner = get_banner(sock)
                    basic_result['banner'] = banner
                
                # Detección de SO usando TTL (solo para Linux/Unix)
                if platform.system().lower() == 'linux':
                    try:
                        ttl = sock.getsockopt(socket.IPPROTO_IP, socket.IP_TTL)
                        os_type = detect_os(ttl)
                        basic_result['os'] = os_type
                    except:
                        pass
                
                # Service fingerprinting si está habilitado
                if service_detection:
                    try:
                        fingerprinter = ServiceFingerprinter(timeout=fingerprint_timeout)
                        service_info = fingerprinter.detect_service(ip, port)
                        
                        basic_result.update({
                            'service_name': service_info.get('service', 'unknown'),
                            'service_product': service_info.get('product', ''),
                            'service_version': service_info.get('version', ''),
                            'service_confidence': service_info.get('confidence', 0),
                            'service_details': service_info.get('details', {})
                        })
                    except Exception as e:
                        basic_result['service_error'] = str(e)
                
                return basic_result
    except Exception as e:
        return None
    return None

def udp_scan(ip, port, timeout):
    """
    Realiza un escaneo de puerto UDP.
    Retorna un diccionario con el resultado si el puerto está abierto, o None si no.
    """
    try:
        start_time = time.perf_counter()
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            
            # Enviar payload aleatorio para provocar respuesta
            payload = bytes(random.getrandbits(8) for _ in range(32))
            sock.sendto(payload, (ip, port))
            
            try:
                data, _ = sock.recvfrom(1024)
                response_time = (time.perf_counter() - start_time) * 1000
                return {
                    'port': port,
                    'state': 'open',
                    'protocol': 'udp',
                    'response_time': response_time,
                    'banner': data[:128].hex()
                }
            except socket.timeout:
                # Puertos UDP sin respuesta podrían estar abiertos
                return {
                    'port': port,
                    'state': 'open|filtered',
                    'protocol': 'udp',
                    'response_time': timeout * 1000
                }
    except:
        return None
    return None

def syn_scan(ip, port, timeout):
    """
    Realiza un escaneo SYN (half-open) más sigiloso.
    Requiere privilegios de root en sistemas Unix.
    """
    try:
        if platform.system().lower() not in ['linux', 'darwin']:
            return None
            
        if os.geteuid() != 0:
            return None
            
        start_time = time.perf_counter()
        
        # Crear socket raw
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)
        sock.settimeout(timeout)
        
        # Construir paquete SYN
        src_port = random.randint(1025, 65535)
        seq = random.randint(0, 4294967295)
        
        # Cabecera TCP
        tcp_header = struct.pack('!HHLLBBHHH', 
                                 src_port, port, seq, 0, 5 << 4, 0x02, 
                                 1024, 0, 0)
        
        # Cabecera IP (simplificada)
        ip_header = b'\x45\x00\x00\x28'  # Version, IHL, Type of Service | Total Length
        ip_header += b'\xab\xcd\x00\x00'  # Identification | Flags, Fragment Offset
        ip_header += b'\x40\x06\xa6\xec'  # TTL, Protocol | Header Checksum
        ip_header += socket.inet_aton(socket.gethostbyname(socket.gethostname()))  # Source IP
        ip_header += socket.inet_aton(ip)  # Destination IP
        
        packet = ip_header + tcp_header
        
        # Enviar paquete
        sock.sendto(packet, (ip, 0))
        
        # Esperar respuesta
        ready = select.select([sock], [], [], timeout)
        if ready[0]:
            response = sock.recv(1024)
            
            # Analizar respuesta (simplificado)
            ip_header_len = (response[0] & 0x0F) * 4
            tcp_header_part = response[ip_header_len:ip_header_len + 20]
            
            flags = struct.unpack('!B', tcp_header_part[13:14])[0]
            if flags & 0x12:  # SYN-ACK
                response_time = (time.perf_counter() - start_time) * 1000
                return {
                    'port': port,
                    'state': 'open',
                    'protocol': 'tcp',
                    'response_time': response_time,
                    'scan_type': 'syn'
                }
        
        return None
        
    except:
        return None
    return None

def scan_port(ip, port, timeout, scan_type='tcp', grab_banner=False, service_detection=False, fingerprint_timeout=3.0):
    """Función de envoltura para diferentes tipos de escaneo con service fingerprinting."""
    if scan_type == 'tcp':
        return tcp_scan(ip, port, timeout, grab_banner, service_detection, fingerprint_timeout)
    elif scan_type == 'udp':
        return udp_scan(ip, port, timeout)
    elif scan_type == 'syn':
        return syn_scan(ip, port, timeout)
    return None

def scan_host_with_progress(ip, ports, timeout, threads, scan_type, stats, show_progress=True, 
                          grab_banner=False, quiet=False, service_detection=False, fingerprint_timeout=3.0):
    """
    Escanea un único host y actualiza el progreso en tiempo real.
    Utiliza un pool de hilos para escanear múltiples puertos a la vez.
    """
    if not show_progress and not quiet:
        print_color(f"\n🎯 Escaneando: {ip}", Colors.CYAN)
        if service_detection:
            print_color(f"   🔍 Service fingerprinting: {Colors.GREEN}HABILITADO{Colors.END}", Colors.CYAN)
    
    host_stats = AdvancedScanStats()
    host_stats.total_tasks = len(ports)
    
    spinner_idx = 0
    start_time = time.time()
    last_update = 0
    update_interval = 0.1
    
    if show_progress and not quiet:
        clear_screen()
        
    # Escanear en chunks para mejor rendimiento
    for port_chunk in chunked_ports(ports, 500):
        with ThreadPoolExecutor(max_workers=threads) as executor:
            futures = {executor.submit(scan_port, ip, port, timeout, scan_type, 
                                     grab_banner, service_detection, fingerprint_timeout): port 
                      for port in port_chunk}
            
            for future in as_completed(futures):
                port = futures[future]
                try:
                    host_stats.update_progress(ip, port)
                    stats.update_progress(ip, port)
                    result = future.result()
                    
                    if result:
                        # Agregar puerto abierto con toda la información
                        host_stats.add_open_port(
                            ip, port, 
                            protocol=result['protocol'],
                            banner=result.get('banner', ''),
                            response_time=result.get('response_time', 0),
                            os_type=result.get('os', ''),
                            service_name=result.get('service_name', 'unknown'),
                            service_version=result.get('service_version', ''),
                            service_product=result.get('service_product', ''),
                            service_confidence=result.get('service_confidence', 0)
                        )
                        stats.add_open_port(
                            ip, port, 
                            protocol=result['protocol'],
                            banner=result.get('banner', ''),
                            response_time=result.get('response_time', 0),
                            os_type=result.get('os', ''),
                            service_name=result.get('service_name', 'unknown'),
                            service_version=result.get('service_version', ''),
                            service_product=result.get('service_product', ''),
                            service_confidence=result.get('service_confidence', 0)
                        )
                        
                        # Mostrar resultado si no está en modo progreso
                        if not show_progress and not quiet and result:
                            state_color = Colors.GREEN if 'open' in result['state'] else Colors.YELLOW
                            service_info = ""
                            
                            # Construir información de servicio para mostrar
                            if service_detection and result.get('service_name', 'unknown') != 'unknown':
                                service_name = result.get('service_product', result.get('service_name', 'unknown'))
                                version = result.get('service_version', '')
                                confidence = result.get('service_confidence', 0)
                                
                                if version:
                                    service_info = f" - {service_name} {version} ({confidence}% conf.)"
                                else:
                                    service_info = f" - {service_name} ({confidence}% conf.)"
                            
                            print_color(f" ✅ {ip}:{port}/{result['protocol']} - {result['state']} ({result.get('response_time', 0):.1f}ms){service_info}", state_color)
                            
                            if result.get('banner') and not service_detection:
                                print_color(f"    🏷️ Banner: {result['banner']}", Colors.CYAN)
                
                    if show_progress and not quiet:
                        now = time.time()
                        if now - last_update > update_interval:
                            elapsed = now - start_time
                            eta = calculate_eta(host_stats, elapsed)
                            show_progress_interface(host_stats, spinner_idx, elapsed, eta, start_time)
                            spinner_idx += 1
                            last_update = now
                except Exception as e:
                    host_stats.add_error()
                    stats.add_error()
    return host_stats

# =============================================================================
# MÓDULO DE EXPORTACIÓN Y RESUMEN
# =============================================================================

def export_json(stats, filename):
    """Exporta los resultados a un archivo JSON con información de servicios."""
    data = {
        'scan_time': datetime.now().isoformat(),
        'total_open_ports': stats.total_found,
        'scan_errors': stats.scan_errors,
        'open_ports': stats.open_ports,
        'response_times': stats.response_times,
        'banners': stats.banners,
        'services': stats.services,
        'service_versions': getattr(stats, 'service_versions', {}),
        'service_products': getattr(stats, 'service_products', {}),
        'service_confidence': getattr(stats, 'service_confidence', {}),
        'os_detections': stats.os_detections
    }
    with open(filename, 'w') as f:
        json.dump(data, f, indent=2)
    print_color(f"📄 Resultados exportados a: {filename}", Colors.CYAN)

def export_csv(stats, filename):
    """Exporta los resultados a un archivo CSV con información de servicios."""
    with open(filename, 'w', newline='') as f:
        writer = csv.writer(f)
        writer.writerow(['IP', 'Port', 'Protocol', 'State', 'Response_Time_ms', 'Service', 'Version', 'Product', 'Confidence', 'Banner', 'OS'])
        for key, data in stats.open_ports.items():
            ip = data['ip']
            protocol = data['protocol']
            for port in data['ports']:
                port_key = f"{port}/{protocol}"
                response_time = stats.response_times.get(ip, {}).get(port_key, 0)
                banner = stats.banners.get(ip, {}).get(port_key, "")
                service = stats.services.get(ip, {}).get(port_key, "")
                version = getattr(stats, 'service_versions', {}).get(ip, {}).get(port_key, "")
                product = getattr(stats, 'service_products', {}).get(ip, {}).get(port_key, "")
                confidence = getattr(stats, 'service_confidence', {}).get(ip, {}).get(port_key, 0)
                os_type = stats.os_detections.get(ip, "")
                writer.writerow([ip, port, protocol, 'open', f"{response_time:.1f}", 
                               service, version, product, confidence, banner, os_type])
    print_color(f"📊 Resultados exportados a: {filename}", Colors.CYAN)

def export_txt(stats, filename):
    """Exporta los resultados a un archivo de texto plano con información de servicios."""
    with open(filename, 'w') as f:
        f.write(f"ESCÁNER DE PUERTOS - RESULTADOS\n================================\n")
        f.write(f"Fecha: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
        f.write(f"Puertos abiertos encontrados: {stats.total_found}\n")
        f.write(f"Errores durante el escaneo: {stats.scan_errors}\n\n")
        for key, data in stats.open_ports.items():
            f.write(f"Host: {data['ip']} ({data['protocol'].upper()})\n")
            if data['ip'] in stats.os_detections:
                f.write(f"OS detectado: {stats.os_detections[data['ip']]}\n")
            f.write(f"Puertos abiertos: {', '.join(map(str, sorted(data['ports'])))}\n")
            for port in data['ports']:
                port_key = f"{port}/{data['protocol']}"
                f.write(f"\n  Puerto {port}:\n")
                if data['ip'] in stats.response_times and port_key in stats.response_times[data['ip']]:
                    f.write(f"    Tiempo respuesta: {stats.response_times[data['ip']][port_key]:.1f}ms\n")
                
                # Información de servicio
                service = stats.services.get(data['ip'], {}).get(port_key, "")
                version = getattr(stats, 'service_versions', {}).get(data['ip'], {}).get(port_key, "")
                product = getattr(stats, 'service_products', {}).get(data['ip'], {}).get(port_key, "")
                confidence = getattr(stats, 'service_confidence', {}).get(data['ip'], {}).get(port_key, 0)
                
                if service:
                    f.write(f"    Servicio: {service}\n")
                if product:
                    f.write(f"    Producto: {product}\n")
                if version:
                    f.write(f"    Versión: {version}\n")
                if confidence > 0:
                    f.write(f"    Confianza: {confidence}%\n")
                
                if data['ip'] in stats.banners and port_key in stats.banners[data['ip']]:
                    f.write(f"    Banner: {stats.banners[data['ip']][port_key]}\n")
            f.write("\n")
    print_color(f"📝 Resultados exportados a: {filename}", Colors.CYAN)

def export_results(stats, format_type, filename):
    """Selecciona y ejecuta la función de exportación adecuada."""
    if format_type == 'json':
        export_json(stats, filename)
    elif format_type == 'csv':
        export_csv(stats, filename)
    elif format_type == 'txt':
        export_txt(stats, filename)

def show_final_summary(all_stats, elapsed_time, targets, ports, quiet=False, service_detection=False):
    """Muestra un resumen profesional del escaneo completo con información de servicios."""
    if quiet:
        return
    
    clear_screen()

    print(f"{Colors.CYAN}╔═══════════════════════════════════════════════════════╗{Colors.END}")
    print(f"{Colors.CYAN}║{Colors.END} {Colors.WHITE}{Colors.BOLD}ESCANEO COMPLETADO{Colors.END} {Colors.CYAN}║{Colors.END}")
    print(f"{Colors.CYAN}╚═══════════════════════════════════════════════════════╝{Colors.END}")

    print(draw_clock(100, 0))

    print(f"\n{Colors.WHITE}📊 ESTADÍSTICAS FINALES:{Colors.END}")
    print(f" ⏱️ Tiempo total: {Colors.GREEN}{format_time(int(elapsed_time))}{Colors.END}")
    print(f" 🎯 Objetivos escaneados: {Colors.GREEN}{len(targets)}{Colors.END}")
    print(f" 🚪 Puertos totales escaneados: {Colors.GREEN}{len(targets) * len(ports):,}{Colors.END}")
    print(f" ✅ Puertos abiertos encontrados: {Colors.GREEN}{all_stats.total_found}{Colors.END}")
    print(f" ❌ Errores: {Colors.RED}{all_stats.scan_errors}{Colors.END}")
    if service_detection:
        print(f" 🔍 Service fingerprinting: {Colors.GREEN}HABILITADO{Colors.END}")

    if all_stats.open_ports:
        print(f"\n{Colors.WHITE}🔍 PUERTOS ABIERTOS:{Colors.END}")
        for key, data in all_stats.open_ports.items():
            ports_str = ", ".join(map(str, sorted(data['ports'])))
            print(f"\n {Colors.CYAN}🎯 {data['ip']} ({data['protocol'].upper()}){Colors.END}")
            if data['ip'] in all_stats.os_detections and all_stats.os_detections[data['ip']]:
                print(f" 🖥️  Sistema operativo: {Colors.MAGENTA}{all_stats.os_detections[data['ip']]}{Colors.END}")
            print(f" {Colors.GREEN}Puertos: {ports_str}{Colors.END}")

            if data['ip'] in all_stats.response_times:
                avg_time = sum(all_stats.response_times[data['ip']].values()) / len(data['ports'])
                print(f" {Colors.YELLOW}⏱️ Tiempo respuesta promedio: {avg_time:.1f}ms{Colors.END}")
            
            # Mostrar servicios detectados si está habilitado service detection
            if service_detection and data['ip'] in getattr(all_stats, 'service_products', {}):
                detected_services = []
                for port in data['ports']:
                    port_key = f"{port}/{data['protocol']}"
                    product = getattr(all_stats, 'service_products', {}).get(data['ip'], {}).get(port_key, '')
                    version = getattr(all_stats, 'service_versions', {}).get(data['ip'], {}).get(port_key, '')
                    confidence = getattr(all_stats, 'service_confidence', {}).get(data['ip'], {}).get(port_key, 0)
                    
                    if product and confidence > 0:
                        service_str = f"{port}:{product}"
                        if version:
                            service_str += f" {version}"
                        service_str += f" ({confidence}%)"
                        detected_services.append(service_str)
                
                if detected_services:
                    print(f" {Colors.MAGENTA}🔍 Servicios detectados:{Colors.END}")
                    for service in detected_services[:5]:  # Mostrar máximo 5
                        print(f"   • {service}")
            
            elif data['ip'] in all_stats.banners:
                print(f" {Colors.MAGENTA}🏷️ Banners capturados: {len(all_stats.banners[data['ip']])}{Colors.END}")
    else:
        print(f"\n{Colors.RED}❌ No se encontraron puertos abiertos{Colors.END}")

    # Resumen de servicios detectados (mejorado)
    if service_detection:
        service_counts = {}
        version_info = {}
        
        for ip, products in getattr(all_stats, 'service_products', {}).items():
            for port_key, product in products.items():
                if product:
                    service_counts[product] = service_counts.get(product, 0) + 1
                    version = getattr(all_stats, 'service_versions', {}).get(ip, {}).get(port_key, '')
                    if version and product not in version_info:
                        version_info[product] = version
        
        if service_counts:
            print(f"\n{Colors.WHITE}📦 RESUMEN DE SERVICIOS DETECTADOS:{Colors.END}")
            for service, count in sorted(service_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
                version_str = f" ({version_info[service]})" if service in version_info else ""
                print(f" {service:<20}{version_str}: {Colors.CYAN}{count}{Colors.END} puertos")
    else:
        # Resumen básico de servicios (sin fingerprinting)
        service_counts = {}
        for ip, services in all_stats.services.items():
            for service in services.values():
                if service:
                    service_counts[service] = service_counts.get(service, 0) + 1
        
        if service_counts:
            print(f"\n{Colors.WHITE}📦 RESUMEN DE SERVICIOS:{Colors.END}")
            for service, count in sorted(service_counts.items(), key=lambda x: x[1], reverse=True)[:10]:
                print(f" {service:<20}: {Colors.CYAN}{count}{Colors.END} puertos")

    print(f"\n{Colors.GREEN}🎉 Escaneo completado exitosamente!{Colors.END}")

# =============================================================================
# MÓDULO PRINCIPAL
# =============================================================================

def create_parser():
    """Configura y retorna el analizador de argumentos de línea de comandos."""
    parser = argparse.ArgumentParser(
        description='🔍 Escáner de Puertos Profesional v3.3 - Con Service Fingerprinting',
        formatter_class=argparse.RawTextHelpFormatter
    )
    
    parser.add_argument('target', help='IP, rango de IPs, CIDR o dominio')
    port_group = parser.add_mutually_exclusive_group()
    
    port_group.add_argument('-p', '--ports', dest='port_list', 
        help='Lista de puertos (ej: "80,443" o "8080-8090")')
    port_group.add_argument('--common', dest='common_ports', action='store_true', 
        help='Escanear 350+ puertos comunes\nagrupados por categorías')
    port_group.add_argument('--top', dest='top_ports', action='store_true', 
        help='Escanear los 1000 puertos\nmás utilizados')
    port_group.add_argument('--all', dest='all_ports', action='store_true', 
        help='Escanear TODOS los puertos\n(1-65535)')
    port_group.add_argument('--categories', nargs='+', 
        choices=list(PORT_CATEGORIES.keys()), 
        help='Escanear categorías específicas:\n' + 
             '\n'.join([f'  - {cat}: {len(ports)} puertos' 
                        for cat, ports in PORT_CATEGORIES.items()]))
    
    parser.add_argument('--start', dest='start_port', type=int, default=1, 
        help='Puerto inicial [default: 1]')
    parser.add_argument('--end', dest='end_port', type=int, default=1000, 
        help='Puerto final [default: 1000]')
    parser.add_argument('-t', '--timeout', type=float, default=1.0, 
        help='Timeout en segundos [default: 1.0]')
    parser.add_argument('--threads', type=int, default=100, 
        help='Hilos de ejecución [default: 100]')
    parser.add_argument('--scan-type', choices=['tcp', 'udp', 'syn'], default='tcp', 
        help='Tipo de escaneo [default: tcp]')
    parser.add_argument('--no-progress', action='store_true', 
        help='Desactivar la interfaz visual de progreso')
    parser.add_argument('-o', '--output', 
        help='Exportar resultados a archivo')
    parser.add_argument('--format', choices=['json', 'csv', 'txt'], default='json', 
        help='Formato de exportación [default: json]')
    parser.add_argument('--banner', action='store_true', 
        help='Capturar banners de servicios')
    parser.add_argument('--os-detect', action='store_true', 
        help='Detectar sistema operativo remoto')
    
    # Nuevos argumentos para service fingerprinting
    parser.add_argument('--service-detection', action='store_true', 
        help='Habilitar detección avanzada de servicios y versiones')
    parser.add_argument('--fingerprint-timeout', type=float, default=3.0,
        help='Timeout específico para fingerprinting [default: 3.0]')
    
    parser.add_argument('-v', '--verbose', action='store_true', 
        help='Mostrar detalles técnicos del escaneo')
    parser.add_argument('--no-banner', action='store_true', 
        help='Omitir el banner de inicio')
    parser.add_argument('--quiet', action='store_true', 
        help='Modo silencioso (solo mostrar resultados finales)')
    
    return parser

def main():
    """Función principal del escáner."""
    parser = create_parser()
    args = parser.parse_args()

    if not args.quiet and not args.no_banner:
        print_banner()
    
    targets = parse_targets(args.target, args.quiet)
    if not targets:
        if not args.quiet:
            print_color("❌ No se encontraron objetivos válidos", Colors.RED)
        sys.exit(1)
    
    ports = get_port_list(args)
    if not ports:
        if not args.quiet:
            print_color("❌ No se especificaron puertos válidos", Colors.RED)
        sys.exit(1)
        
    if not args.quiet:
        print_color(f"🎯 Objetivos: {len(targets)}", Colors.CYAN)
        print_color(f"🚪 Puertos: {len(ports)}", Colors.CYAN)
        print_color(f"⚡ Hilos: {args.threads}", Colors.CYAN)
        print_color(f"⏱️ Timeout: {args.timeout}s", Colors.CYAN)
        print_color(f"🔍 Tipo de escaneo: {args.scan_type.upper()}", Colors.CYAN)
        if args.service_detection:
            print_color(f"🔬 Service fingerprinting: {Colors.GREEN}HABILITADO{Colors.END} (timeout: {args.fingerprint_timeout}s)", Colors.CYAN)
        if not args.no_progress and not args.quiet:
            print_color(f"📊 Reloj digital: {Colors.GREEN}Activado{Colors.END}", Colors.CYAN)
        print()
    
    all_stats = AdvancedScanStats()
    all_stats.total_tasks = len(targets) * len(ports)
    start_time = time.time()
    
    try:
        # Bucle principal que itera sobre cada objetivo y lo escanea
        for target in targets:
            host_stats = scan_host_with_progress(
                target, 
                ports, 
                args.timeout, 
                args.threads, 
                args.scan_type, 
                all_stats, 
                show_progress=not args.no_progress and not args.quiet,
                grab_banner=args.banner,
                quiet=args.quiet,
                service_detection=args.service_detection,
                fingerprint_timeout=args.fingerprint_timeout
            )
            
            # Unimos los resultados del host al objeto de estadísticas global
            for key, data in host_stats.open_ports.items():
                if key not in all_stats.open_ports:
                    all_stats.open_ports[key] = data
                else:
                    all_stats.open_ports[key]['ports'].extend(data['ports'])
                    all_stats.open_ports[key]['ports'] = sorted(set(all_stats.open_ports[key]['ports']))
            
            # Unir información de servicios
            for attr in ['banners', 'services', 'service_versions', 'service_products', 'service_confidence', 'response_times']:
                host_attr = getattr(host_stats, attr, {})
                stats_attr = getattr(all_stats, attr, {})
                for ip, data in host_attr.items():
                    if ip not in stats_attr:
                        stats_attr[ip] = {}
                    stats_attr[ip].update(data)
                
            for ip, os_type in host_stats.os_detections.items():
                all_stats.os_detections[ip] = os_type
                
        elapsed_time = time.time() - start_time
        
        if not args.quiet:
            show_final_summary(all_stats, elapsed_time, targets, ports, args.quiet, args.service_detection)
            
        if args.output:
            export_results(all_stats, args.format, args.output)
            if not args.quiet:
                print_color(f"📄 Resultados exportados a: {args.output}", Colors.CYAN)
        
        if not args.quiet:
            print_color(f"\n🎉 Escaneo completado exitosamente en {format_time(int(elapsed_time))}!", Colors.GREEN)
        
    except KeyboardInterrupt:
        if not args.quiet:
            print_color("\n⚠️ Escaneo interrumpido por el usuario", Colors.YELLOW)
        elapsed_time = time.time() - start_time
        if all_stats.total_found > 0 and not args.quiet:
            print_color(f"\n📊 Resultados parciales:", Colors.CYAN)
            print_color(f" ⏱️ Tiempo transcurrido: {format_time(int(elapsed_time))}", Colors.WHITE)
            print_color(f" ✅ Puertos abiertos encontrados: {all_stats.total_found}", Colors.GREEN)
            if args.output:
                export_results(all_stats, args.format, args.output)
                print_color(f"📄 Resultados parciales guardados en: {args.output}", Colors.CYAN)
        sys.exit(0)
    except Exception as e:
        if not args.quiet:
            print_color(f"\n❌ Error durante el escaneo: {str(e)}", Colors.RED)
        sys.exit(1)

if __name__ == "__main__":
    main()
