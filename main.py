import os
import sys
import json
import socket
import ssl
import time
import hashlib
import base64
import random
import string
import threading
import subprocess
import re
import math
from datetime import datetime
from typing import List, Dict, Tuple, Optional, Any
from urllib.parse import urlparse, urljoin, quote, unquote
from http.client import HTTPConnection, HTTPSConnection
from ipaddress import ip_address, ip_network
from dataclasses import dataclass, field
from enum import Enum
from concurrent.futures import ThreadPoolExecutor, as_completed
import requests
from bs4 import BeautifulSoup
import dns.resolver
import whois
import speedtest
from colorama import init, Fore, Back, Style, just_fix_windows_console

init(autoreset=True)
just_fix_windows_console()

# ============================================================================
# DATACLASSES & ENUMS
# ============================================================================

class Severity(Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

@dataclass
class IPInfo:
    ip: str
    city: str = ""
    region: str = ""
    country: str = ""
    country_code: str = ""
    timezone: str = ""
    isp: str = ""
    org: str = ""
    as_number: str = ""
    latitude: float = 0.0
    longitude: float = 0.0
    postal: str = ""

@dataclass
class Vulnerability:
    type: str
    severity: Severity
    description: str
    location: str

@dataclass
class WebScanResult:
    url: str
    status: int = 0
    server: str = ""
    technologies: List[str] = field(default_factory=list)
    security_headers: Dict[str, str] = field(default_factory=dict)
    vulnerabilities: List[Vulnerability] = field(default_factory=list)
    forms: List[Dict] = field(default_factory=list)
    links: List[str] = field(default_factory=list)
    load_time: float = 0.0
    ssl_info: Dict = field(default_factory=dict)
    directory_findings: List[Dict] = field(default_factory=list)

@dataclass
class PortScanResult:
    port: int
    state: str
    service: str = ""
    version: str = ""

@dataclass
class NetworkInterface:
    name: str
    ip: str
    mac: str = ""
    netmask: str = ""
    mtu: int = 1500
    is_up: bool = False

# ============================================================================
# UTILITY FUNCTIONS
# ============================================================================

def clear_screen():
    """Clear terminal screen"""
    os.system('cls' if os.name == 'nt' else 'clear')

def print_header(text: str):
    """Print formatted header"""
    print(f"\n{Fore.CYAN}{'='*70}")
    print(f"{Fore.YELLOW}{text:^70}")
    print(f"{Fore.CYAN}{'='*70}{Style.RESET_ALL}")

def print_section(text: str):
    """Print section header"""
    print(f"\n{Fore.GREEN}[ {text} ]{Style.RESET_ALL}")
    print(f"{Fore.GREEN}{'-'*len(text):->70}{Style.RESET_ALL}")

def print_success(message: str):
    """Print success message"""
    print(f"{Fore.GREEN}[✓] {message}{Style.RESET_ALL}")

def print_error(message: str):
    """Print error message"""
    print(f"{Fore.RED}[✗] {message}{Style.RESET_ALL}")

def print_warning(message: str):
    """Print warning message"""
    print(f"{Fore.YELLOW}[⚠] {message}{Style.RESET_ALL}")

def print_info(message: str):
    """Print info message"""
    print(f"{Fore.BLUE}[i] {message}{Style.RESET_ALL}")

def loading_animation(message: str, duration: int = 2):
    """Show loading animation"""
    print(f"\n{Fore.BLUE}[*] {message}{Style.RESET_ALL}")
    for _ in range(duration * 2):
        time.sleep(0.5)
        print(f"{Fore.BLUE}.{Style.RESET_ALL}", end='', flush=True)
    print()

def get_user_input(prompt: str, default: str = "") -> str:
    """Get user input with colored prompt"""
    print(f"{Fore.CYAN}[?] {prompt}{Style.RESET_ALL}")
    user_input = input(f"{Fore.WHITE}>>> {Style.RESET_ALL}").strip()
    return user_input if user_input else default

def wait_for_enter():
    """Wait for Enter key"""
    input(f"\n{Fore.CYAN}[Press Enter to continue...]{Style.RESET_ALL}")

def format_bytes(bytes_num: int) -> str:
    """Format bytes to human readable"""
    if bytes_num == 0:
        return "0 B"
    units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB']
    i = int(math.floor(math.log(bytes_num, 1024)))
    p = math.pow(1024, i)
    s = round(bytes_num / p, 2)
    return f"{s} {units[i]}"

# ============================================================================
# MAIN APPLICATION
# ============================================================================

class NetworkSecurityAnalyzer:
    """Main application class"""
    
    def __init__(self):
        self.running = True
        
    def show_welcome(self):
        """Show welcome screen"""
        clear_screen()
        print(f"""{Fore.CYAN}
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║              ███████╗███████╗ ██████╗██╗   ██╗███████╗██████╗                ║
║              ██╔════╝██╔════╝██╔════╝██║   ██║██╔════╝██╔══██╗               ║
║              ███████╗█████╗  ██║     ██║   ██║█████╗  ██████╔╝               ║
║              ╚════██║██╔══╝  ██║     ██║   ██║██╔══╝  ██╔══██╗               ║
║              ███████║███████╗╚██████╗╚██████╔╝███████╗██║  ██║               ║
║              ╚══════╝╚══════╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═╝               ║
║                                                                              ║
║                  NETWORK & WEB SECURITY ANALYZER v4.1                       ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
{Style.RESET_ALL}""")
        
        loading_animation("Initializing security modules", 3)
        print_success("All systems ready")
        time.sleep(1)
    
    def show_main_menu(self) -> str:
        """Show main menu and get user choice"""
        clear_screen()
        print(f"""{Fore.CYAN}
╔══════════════════════════════════════════════════════════════════════════════╗
║                         MAIN APPLICATION MENU                                ║
╠══════════════════════════════════════════════════════════════════════════════╣
║                                                                              ║
║  ┌────────────────────────────────────────────────────────────────────────┐  ║
║  │                      NETWORK ANALYSIS                                  │  ║
║  ├────────────────────────────────────────────────────────────────────────┤  ║
║  │  [1] █ NETWORK ANALYZER                                               │  ║
║  │      └─ Analisis jaringan lengkap dengan berbagai tools               │  ║
║  │                                                                        │  ║
║  │  [2] █ IP ADDRESS TRACKER                                            │  ║
║  │      └─ Lacak informasi detail IP & geolokasi                         │  ║
║  └────────────────────────────────────────────────────────────────────────┘  ║
║                                                                              ║
║  ┌────────────────────────────────────────────────────────────────────────┐  ║
║  │                      WEB SECURITY                                     │  ║
║  ├────────────────────────────────────────────────────────────────────────┤  ║
║  │  [3] █ WEB VULNERABILITY SCANNER                                     │  ║
║  │      └─ Scan website untuk celah keamanan & vulnerabilities           │  ║
║  │                                                                        │  ║
║  │  [4] █ SHORT LINK CHECKER                                            │  ║
║  │      └─ Analisis dan verifikasi keamanan link shortened               │  ║
║  └────────────────────────────────────────────────────────────────────────┘  ║
║                                                                              ║
║  ┌────────────────────────────────────────────────────────────────────────┐  ║
║  │                      SECURITY TOOLS                                    │  ║
║  ├────────────────────────────────────────────────────────────────────────┤  ║
║  │  [5] █ PASSWORD GENERATOR                                             │  ║
║  │      └─ Generate & analisis kekuatan password                         │  ║
║  │                                                                        │  ║
║  │  [6] █ CRYPTOGRAPHY TOOLS                                            │  ║
║  │      └─ Enkripsi, hash, dan tools kriptografi lainnya                 │  ║
║  └────────────────────────────────────────────────────────────────────────┘  ║
║                                                                              ║
║  ┌────────────────────────────────────────────────────────────────────────┐  ║
║  │  [7] █ MEDIA & FILE DOWNLOADER                                       │  ║
║  │      └─ Download file dari URL dengan progress bar                    │  ║
║  └────────────────────────────────────────────────────────────────────────┘  ║
║                                                                              ║
║  ┌────────────────────────────────────────────────────────────────────────┐  ║
║  │  [8] █ ABOUT & INFORMATION                                           │  ║
║  │  [9] █ EXIT APPLICATION                                              │  ║
║  └────────────────────────────────────────────────────────────────────────┘  ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
{Style.RESET_ALL}""")
        
        while True:
            choice = get_user_input("Pilih menu (1-9)")
            if choice in [str(i) for i in range(1, 10)]:
                return choice
            print_error(f"Pilihan '{choice}' tidak valid! Silakan pilih 1-9")
    
    def run(self):
        """Main application loop"""
        self.show_welcome()
        
        while self.running:
            choice = self.show_main_menu()
            
            if choice == "1":
                self.network_analyzer()
            elif choice == "2":
                self.ip_tracker()
            elif choice == "3":
                self.web_scanner()
            elif choice == "4":
                self.short_link_checker()
            elif choice == "5":
                self.password_generator()
            elif choice == "6":
                self.crypto_tools()
            elif choice == "7":
                self.downloader()
            elif choice == "8":
                self.show_about()
            elif choice == "9":
                self.exit_app()
            
            if choice != "9":
                wait_for_enter()
    
    def show_about(self):
        """Show about information"""
        clear_screen()
        print_header("ABOUT & INFORMATION")
        
        print(f"""
{Fore.YELLOW}█ APPLICATION INFORMATION:{Style.RESET_ALL}

  • Name     : Network & Web Security Analyzer
  • Version  : 4.1
  • Developer: @akbarbjirr
  • Platform : Cross-platform
  • Language : Python 3.x

{Fore.YELLOW}█ TOOLS & FEATURES:{Style.RESET_ALL}

  ✓ Network Interface Analysis
  ✓ DNS Analysis & Resolution
  ✓ Port Scanning
  ✓ Web Vulnerability Scanning
  ✓ XSS & SQL Injection Detection
  ✓ Password Generation & Analysis
  ✓ Cryptographic Tools
  ✓ Link Security Analysis
  ✓ YouTube/TikTok Downloader
  ✓ MediaFire Downloader

{Fore.YELLOW}█ LEGAL DISCLAIMER:{Style.RESET_ALL}

  • Use only for authorized testing
  • Educational and security research purposes only
  • Respect privacy and applicable laws
  • Not for malicious activities

{Fore.YELLOW}█ DEPENDENCIES:{Style.RESET_ALL}

  • requests        - HTTP requests
  • beautifulsoup4  - HTML parsing
  • dnspython       - DNS queries
  • speedtest-cli   - Bandwidth test
  • colorama        - Terminal colors
""")
    
    def exit_app(self):
        """Exit application"""
        clear_screen()
        print(f"""{Fore.CYAN}
╔══════════════════════════════════════════════════════════════════════════════╗
║                                                                              ║
║                             THANK YOU FOR USING                             ║
║                                                                              ║
║                     NETWORK & WEB SECURITY ANALYZER                        ║
║                                                                              ║
║                              by: @akbarbjirr                                 ║
║                                                                              ║
║                        Application is shutting down...                       ║
║                                                                              ║
╚══════════════════════════════════════════════════════════════════════════════╝
{Style.RESET_ALL}""")
        
        loading_animation("Closing modules and connections", 2)
        self.running = False

# ============================================================================
# 1. NETWORK ANALYZER
# ============================================================================

    def network_analyzer(self):
        """Network analyzer menu"""
        while True:
            clear_screen()
            print_header("NETWORK ANALYZER")
            
            print(f"""
{Fore.YELLOW}[NETWORK ANALYSIS TOOLS]{Style.RESET_ALL}
  [1] █ SHOW NETWORK INTERFACES
  [2] █ DNS ANALYSIS
  [3] █ PING SWEEP
  [4] █ PORT SCAN
  [5] █ WHOIS LOOKUP
  [6] █ BANDWIDTH TEST
  [7] █ LAN HEALTH CHECK
  [8] █ BACK TO MAIN MENU
""")
            
            choice = get_user_input("Pilih tool (1-8)")
            
            if choice == "1":
                self.show_network_interfaces()
            elif choice == "2":
                self.dns_analysis()
            elif choice == "3":
                self.ping_sweep()
            elif choice == "4":
                self.port_scan()
            elif choice == "5":
                self.whois_lookup()
            elif choice == "6":
                self.bandwidth_test()
            elif choice == "7":
                self.lan_health_check()
            elif choice == "8":
                return
            else:
                print_error("Pilihan tidak valid!")
            
            if choice != "8":
                wait_for_enter()
    
    def show_network_interfaces(self):
        """Show network interfaces"""
        clear_screen()
        print_header("NETWORK INTERFACES")
        
        try:
            import netifaces
            
            interfaces = netifaces.interfaces()
            
            for i, iface in enumerate(interfaces):
                addrs = netifaces.ifaddresses(iface)
                
                print(f"\n{Fore.CYAN}[{i+1}] {iface}{Style.RESET_ALL}")
                
                mac = ""
                if netifaces.AF_LINK in addrs:
                    mac = addrs[netifaces.AF_LINK][0].get('addr', 'N/A')
                print(f"  MAC: {mac}")
                
                if netifaces.AF_INET in addrs:
                    for addr in addrs[netifaces.AF_INET]:
                        ip = addr.get('addr', '')
                        netmask = addr.get('netmask', '')
                        print(f"  IP: {ip}/{netmask}")
                
                if netifaces.AF_INET6 in addrs:
                    for addr in addrs[netifaces.AF_INET6]:
                        ip = addr.get('addr', '')
                        print(f"  IPv6: {ip}")
                
        except ImportError:
            print_warning("netifaces library not installed")
            print_info("Install: pip install netifaces")
            
            hostname = socket.gethostname()
            ip = socket.gethostbyname(hostname)
            print(f"\nHostname: {hostname}")
            print(f"IP Address: {ip}")
    
    def dns_analysis(self):
        """DNS analysis tool"""
        clear_screen()
        print_header("DNS ANALYSIS")
        
        target = get_user_input("Enter domain or IP (example: google.com)")
        
        if not target:
            print_error("Target tidak boleh kosong!")
            return
        
        loading_animation(f"Performing DNS analysis for {target}", 2)
        
        try:
            print_section("A RECORDS")
            try:
                answers = dns.resolver.resolve(target, 'A')
                for rdata in answers:
                    print(f"  • {rdata.address}")
                    try:
                        rev = dns.reversename.from_address(rdata.address)
                        rev_answers = dns.resolver.resolve(rev, 'PTR')
                        for rev_data in rev_answers:
                            print(f"    ↳ Reverse: {rev_data.target}")
                    except:
                        pass
            except:
                print_error("  No A records found")
            
            print_section("MX RECORDS")
            try:
                answers = dns.resolver.resolve(target, 'MX')
                for rdata in answers:
                    print(f"  • {rdata.exchange} (Priority: {rdata.preference})")
            except:
                print_error("  No MX records found")
            
            print_section("NS RECORDS")
            try:
                answers = dns.resolver.resolve(target, 'NS')
                for rdata in answers:
                    print(f"  • {rdata.target}")
            except:
                print_error("  No NS records found")
            
            print_section("TXT RECORDS")
            try:
                answers = dns.resolver.resolve(target, 'TXT')
                for rdata in answers:
                    for txt in rdata.strings:
                        print(f"  • {txt.decode()}")
            except:
                print_error("  No TXT records found")
            
            print_section("CNAME RECORD")
            try:
                answers = dns.resolver.resolve(target, 'CNAME')
                for rdata in answers:
                    print(f"  • {rdata.target}")
            except:
                print_error("  No CNAME record found")
                
        except Exception as e:
            print_error(f"DNS analysis failed: {e}")
    
    def ping_sweep(self):
        """Ping sweep tool"""
        clear_screen()
        print_header("PING SWEEP")
        
        ip_range = get_user_input("Enter IP range (example: 192.168.1.1-192.168.1.254)")
        
        if not ip_range:
            print_error("IP range tidak boleh kosong!")
            return
        
        loading_animation(f"Scanning network {ip_range}", 1)
        
        print_section("PING SWEEP RESULTS")
        
        try:
            if '-' in ip_range:
                start_ip, end_ip = ip_range.split('-')
                start_ip = start_ip.strip()
                end_ip = end_ip.strip()
                
                start = int(ip_address(start_ip))
                end = int(ip_address(end_ip))
                
                active_hosts = []
                
                def check_host(ip):
                    try:
                        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        sock.settimeout(1)
                        result = sock.connect_ex((str(ip_address(ip)), 80))
                        sock.close()
                        
                        if result == 0:
                            try:
                                hostname = socket.gethostbyaddr(str(ip_address(ip)))[0]
                            except:
                                hostname = ""
                            
                            with threading.Lock():
                                active_hosts.append((str(ip_address(ip)), hostname))
                                print(f"  ✓ {str(ip_address(ip)):15s}", end="")
                                if hostname:
                                    print(f" - {hostname}")
                                else:
                                    print()
                    except:
                        pass
                
                with ThreadPoolExecutor(max_workers=50) as executor:
                    futures = [executor.submit(check_host, ip) for ip in range(start, end + 1)]
                    for future in as_completed(futures):
                        future.result()
                
                print(f"\n  Found {len(active_hosts)} active hosts")
                
            else:
                ip = ip_range.strip()
                try:
                    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    sock.settimeout(2)
                    result = sock.connect_ex((ip, 80))
                    sock.close()
                    
                    if result == 0:
                        print_success(f"Host {ip} is alive")
                    else:
                        print_error(f"Host {ip} is not responding")
                except Exception as e:
                    print_error(f"Error: {e}")
                    
        except Exception as e:
            print_error(f"Ping sweep failed: {e}")
    
    def port_scan(self):
        """Port scanner"""
        clear_screen()
        print_header("PORT SCANNER")
        
        target = get_user_input("Enter target host/IP")
        
        if not target:
            print_error("Target tidak boleh kosong!")
            return
        
        port_range = get_user_input("Port range (example: 1-1000, default: 1-1024)")
        
        start_port = 1
        end_port = 1024
        
        if port_range and '-' in port_range:
            try:
                start, end = port_range.split('-')
                start_port = int(start.strip())
                end_port = int(end.strip())
            except:
                print_warning("Invalid port range, using default")
        
        loading_animation(f"Scanning {target} ports {start_port}-{end_port}", 1)
        
        print_section("SCAN RESULTS")
        
        open_ports = []
        start_time = time.time()
        
        def scan_port(port):
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(2)
                result = sock.connect_ex((target, port))
                sock.close()
                
                if result == 0:
                    try:
                        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                        sock.settimeout(2)
                        sock.connect((target, port))
                        sock.send(b'HEAD / HTTP/1.0\r\n\r\n')
                        banner = sock.recv(1024).decode('utf-8', errors='ignore').strip()
                        sock.close()
                        
                        if '\n' in banner:
                            banner = banner.split('\n')[0]
                    except:
                        banner = ""
                    
                    service = self.get_service_name(port)
                    
                    with threading.Lock():
                        open_ports.append(port)
                        print(f"  ✓ {port:5d} - OPEN [{service}]", end="")
                        if banner:
                            print(f" - {banner[:50]}")
                        else:
                            print()
            except:
                pass
        
        with ThreadPoolExecutor(max_workers=100) as executor:
            futures = [executor.submit(scan_port, port) for port in range(start_port, end_port + 1)]
            for future in as_completed(futures):
                future.result()
        
        duration = time.time() - start_time
        
        print(f"\n  Scan completed in {duration:.2f} seconds")
        print(f"  Open ports: {len(open_ports)}/{end_port - start_port + 1}")
        
        if open_ports:
            print(f"  Open ports list: {', '.join(map(str, open_ports))}")
    
    def get_service_name(self, port: int) -> str:
        """Get service name for port"""
        services = {
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            143: "IMAP",
            443: "HTTPS",
            465: "SMTPS",
            587: "SMTP-Submission",
            993: "IMAPS",
            995: "POP3S",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            6379: "Redis",
            8000: "HTTP-Alt",
            8080: "HTTP-Proxy",
            8443: "HTTPS-Alt",
            27017: "MongoDB",
        }
        return services.get(port, "Unknown")
    
    def whois_lookup(self):
        """WHOIS lookup tool"""
        clear_screen()
        print_header("WHOIS LOOKUP")
        
        target = get_user_input("Enter domain or IP")
        
        if not target:
            print_error("Target tidak boleh kosong!")
            return
        
        loading_animation(f"Performing WHOIS lookup for {target}", 2)
        
        print_section("WHOIS INFORMATION")
        
        try:
            w = whois.whois(target)
            
            if isinstance(w.domain_name, list):
                domain_name = w.domain_name[0]
            else:
                domain_name = w.domain_name
            
            print(f"  Domain: {domain_name}")
            print(f"  Registrar: {w.registrar}")
            print(f"  Creation Date: {w.creation_date}")
            print(f"  Expiration Date: {w.expiration_date}")
            print(f"  Updated Date: {w.updated_date}")
            
            if w.name_servers:
                print(f"  Name Servers:")
                for ns in w.name_servers:
                    print(f"    • {ns}")
            
            if w.emails:
                print(f"  Contact Emails:")
                for email in w.emails:
                    print(f"    • {email}")
            
            if w.org:
                print(f"  Organization: {w.org}")
            if w.country:
                print(f"  Country: {w.country}")
            if w.city:
                print(f"  City: {w.city}")
                
        except Exception as e:
            print_error(f"WHOIS lookup failed: {e}")
            print_info("Trying alternative method...")
            
            try:
                result = subprocess.run(['whois', target], 
                                      capture_output=True, 
                                      text=True, 
                                      timeout=10)
                if result.returncode == 0:
                    lines = result.stdout.split('\n')
                    for line in lines[:50]:
                        if line.strip() and not line.startswith('%') and not line.startswith('#'):
                            if any(keyword in line.lower() for keyword in 
                                  ['domain', 'registrar', 'created', 'expires', 'updated', 'name server']):
                                print(f"  {line.strip()}")
                else:
                    print_error("WHOIS command failed")
            except:
                print_error("All WHOIS methods failed")
    
    def bandwidth_test(self):
        """Bandwidth test tool"""
        clear_screen()
        print_header("BANDWIDTH TEST")
        
        print_section("BANDWIDTH ANALYSIS")
        
        try:
            print_info("Testing download speed...")
            st = speedtest.Speedtest()
            st.get_best_server()
            
            download_speed = st.download() / 1_000_000  # Convert to Mbps
            print_success(f"Download: {download_speed:.2f} Mbps")
            
            print_info("Testing upload speed...")
            upload_speed = st.upload() / 1_000_000  # Convert to Mbps
            print_success(f"Upload:   {upload_speed:.2f} Mbps")
            
            ping = st.results.ping
            print_success(f"Latency:  {ping:.2f} ms")
            
            print(f"\n  Download Performance: ", end="")
            if download_speed > 100:
                print(f"EXCELLENT {Fore.GREEN}██████████{Style.RESET_ALL}")
            elif download_speed > 50:
                print(f"GOOD {Fore.GREEN}████████░░{Style.RESET_ALL}")
            elif download_speed > 25:
                print(f"FAIR {Fore.YELLOW}█████░░░░░{Style.RESET_ALL}")
            elif download_speed > 10:
                print(f"POOR {Fore.RED}███░░░░░░░{Style.RESET_ALL}")
            else:
                print(f"VERY POOR {Fore.RED}█░░░░░░░░░{Style.RESET_ALL}")
                
        except Exception as e:
            print_error(f"Bandwidth test failed: {e}")
            print_info("Make sure speedtest-cli is installed: pip install speedtest-cli")
    
    def lan_health_check(self):
        """LAN health check"""
        clear_screen()
        print_header("LAN HEALTH CHECK")
        
        print_section("LAN & INTERNET HEALTH")
        
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()
            
            print(f"  Local IP:  {local_ip}")
            
            ip_parts = local_ip.split('.')
            gateway_ip = f"{ip_parts[0]}.{ip_parts[1]}.{ip_parts[2]}.1"
            print(f"  Gateway:   {gateway_ip} (Assumed)")
            
            print(f"\n  [Checking Gateway Connection...]")
            
            gw_result = self.check_ping(gateway_ip)
            if gw_result['success']:
                print_success(f"  Gateway Reachable. Avg Latency: {gw_result['avg']:.2f}ms")
            else:
                print_error("  Gateway Unreachable")
            
            print(f"\n  [Checking Internet Connectivity...]")
            internet_result = self.check_ping("8.8.8.8")
            if internet_result['success']:
                print_success(f"  Internet Connected. Avg Latency: {internet_result['avg']:.2f}ms")
            else:
                print_error("  No Internet Connection")

            print(f"\n  [Checking DNS Resolution...]")
            start = time.time()
            try:
                socket.gethostbyname("google.com")
                dns_time = (time.time() - start) * 1000
                print_success(f"  DNS Resolution Working. Time: {dns_time:.2f}ms")
                dns_ok = True
            except:
                print_error("  DNS Resolution Failed")
                dns_ok = False
            
            print(f"\n  REVIEW: ", end="")
            
            score = 0
            if gw_result['success']:
                score += 3
            if internet_result['success']:
                score += 4
            if dns_ok:
                score += 3
            
            if score >= 9:
                print(f"EXCELLENT (Stable Network) {Fore.GREEN}██████████{Style.RESET_ALL}")
            elif score >= 6:
                print(f"GOOD (Usable) {Fore.GREEN}███████░░░{Style.RESET_ALL}")
            elif score >= 3:
                print(f"POOR (Issues Detected) {Fore.YELLOW}████░░░░░░{Style.RESET_ALL}")
            else:
                print(f"CRITICAL (Offline) {Fore.RED}█░░░░░░░░░{Style.RESET_ALL}")
                
        except Exception as e:
            print_error(f"LAN health check failed: {e}")
    
    def check_ping(self, host: str, count: int = 3) -> Dict:
        """Check ping to host"""
        results = []
        
        for i in range(count):
            try:
                start = time.time()
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((host, 80))
                sock.close()
                
                if result == 0:
                    latency = (time.time() - start) * 1000
                    results.append(latency)
                time.sleep(0.1)
            except:
                pass
        
        if results:
            avg = sum(results) / len(results)
            return {'success': True, 'avg': avg}
        else:
            return {'success': False, 'avg': 0}

# ============================================================================
# 2. IP TRACKER
# ============================================================================

    def ip_tracker(self):
        """IP tracker menu"""
        while True:
            clear_screen()
            print_header("IP ADDRESS TRACKER")
            
            print(f"""
{Fore.YELLOW}[IP TRACKER OPTIONS]{Style.RESET_ALL}
  [1] █ TRACK MY IP ADDRESS
  [2] █ TRACK SPECIFIC IP
  [3] █ BACK TO MAIN MENU
""")
            
            choice = get_user_input("Pilih opsi (1-3)")
            
            if choice == "1":
                self.track_my_ip()
            elif choice == "2":
                self.track_specific_ip()
            elif choice == "3":
                return
            else:
                print_error("Pilihan tidak valid!")
            
            if choice != "3":
                wait_for_enter()
    
    def track_my_ip(self):
        """Track current IP"""
        clear_screen()
        print_header("MY IP ADDRESS TRACKER")
        
        loading_animation("Getting your IP information", 2)
        
        try:
            response = requests.get("https://api.ipify.org?format=json", timeout=10)
            ip_data = response.json()
            ip = ip_data.get('ip', 'Unknown')
            
            print_section("YOUR PUBLIC IP")
            print(f"  IP Address: {ip}")
            
            self.get_ip_info(ip)
            
        except Exception as e:
            print_error(f"Failed to get IP: {e}")
    
    def track_specific_ip(self):
        """Track specific IP"""
        clear_screen()
        print_header("TRACK SPECIFIC IP")
        
        ip = get_user_input("Enter IP address")
        
        if not ip:
            print_error("IP address tidak boleh kosong!")
            return
        
        try:
            ip_address(ip)
        except:
            print_error("IP address tidak valid!")
            return
        
        loading_animation(f"Tracking IP: {ip}", 2)
        
        self.get_ip_info(ip)
    
    def get_ip_info(self, ip: str):
        """Get IP information from APIs"""
        print_section("IP INFORMATION")
        
        apis = [
            f"http://ip-api.com/json/{ip}",
            f"https://ipinfo.io/{ip}/json",
        ]
        
        for api_url in apis:
            try:
                response = requests.get(api_url, timeout=10)
                data = response.json()
                
                if 'ip' in data or 'query' in data:
                    print(f"  IP: {data.get('ip', data.get('query', ip))}")
                    
                    if 'city' in data:
                        print(f"  City: {data['city']}")
                    if 'region' in data:
                        print(f"  Region: {data['region']}")
                    if 'country' in data:
                        print(f"  Country: {data['country']}")
                    if 'isp' in data or 'org' in data:
                        isp = data.get('isp', data.get('org', 'Unknown'))
                        print(f"  ISP/Org: {isp}")
                    if 'timezone' in data:
                        print(f"  Timezone: {data['timezone']}")
                    if 'lat' in data and 'lon' in data:
                        print(f"  Location: {data['lat']}, {data['lon']}")
                
                    print(f"\n  Google Maps: https://www.google.com/maps/search/?api=1&query={data.get('lat', '')},{data.get('lon', '')}")
                    
                    break
                    
            except Exception as e:
                continue
        
        else:
            print_error("  Could not retrieve IP information")

# ============================================================================
# 3. WEB SCANNER
# ============================================================================

    def web_scanner(self):
        """Web scanner menu"""
        while True:
            clear_screen()
            print_header("WEB VULNERABILITY SCANNER")
            
            print(f"""
{Fore.YELLOW}[WEB SECURITY TOOLS]{Style.RESET_ALL}
  [1] █ SINGLE URL SECURITY SCAN
  [2] █ XSS VULNERABILITY TEST
  [3] █ SQL INJECTION TEST
  [4] █ DIRECTORY DISCOVERY
  [5] █ HEADER SECURITY ANALYSIS
  [6] █ SSL/TLS SCAN
  [7] █ BACK TO MAIN MENU
""")
            
            choice = get_user_input("Pilih tool (1-7)")
            
            if choice == "1":
                self.single_url_scan()
            elif choice == "2":
                self.xss_test()
            elif choice == "3":
                self.sql_injection_test()
            elif choice == "4":
                self.directory_discovery()
            elif choice == "5":
                self.header_analysis()
            elif choice == "6":
                self.ssl_scan()
            elif choice == "7":
                return
            else:
                print_error("Pilihan tidak valid!")
            
            if choice != "7":
                wait_for_enter()
    
    def single_url_scan(self):
        """Single URL security scan"""
        clear_screen()
        print_header("URL SECURITY SCAN")
        
        target_url = get_user_input("Enter target URL (example: https://example.com)")
        
        if not target_url:
            print_error("URL tidak boleh kosong!")
            return
        
        if not target_url.startswith(('http://', 'https://')):
            target_url = 'https://' + target_url
        
        loading_animation(f"Scanning {target_url} for vulnerabilities", 3)
        
        result = WebScanResult(url=target_url)
        
        print_section("BASIC INFORMATION")
        
        try:
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
            }
            
            start_time = time.time()
            response = requests.get(target_url, headers=headers, timeout=10, verify=False)
            result.load_time = time.time() - start_time
            
            result.status = response.status_code
            result.server = response.headers.get('Server', 'Unknown')
            
            print(f"  Status Code: {result.status} {response.reason}")
            print(f"  Server: {result.server}")
            print(f"  Load Time: {result.load_time:.2f}s")
            
            if target_url.startswith('https://'):
                print_success("  SSL/TLS: ✓ Enabled")
                result.ssl_info['valid'] = True
            else:
                print_warning("  SSL/TLS: ✗ Not enabled (INSECURE)")
                result.vulnerabilities.append(
                    Vulnerability("SSL/TLS", Severity.HIGH, 
                                "Website not using HTTPS", "Protocol"))
            
            print_section("SECURITY HEADERS ANALYSIS")
            self.check_security_headers(response, result)
            
            result.technologies = self.detect_technologies(response.text, response.headers)
            
            self.check_content_vulnerabilities(response.text, target_url, result)
            
            print_section("DIRECTORY DISCOVERY")
            self.perform_directory_discovery(target_url, result)
            
            self.display_web_scan_results(result)
            
        except Exception as e:
            print_error(f"Scan failed: {e}")
    
    def check_security_headers(self, response, result: WebScanResult):
        """Check security headers"""
        security_headers = [
            'X-Frame-Options',
            'X-Content-Type-Options',
            'X-XSS-Protection',
            'Content-Security-Policy',
            'Strict-Transport-Security',
            'Referrer-Policy',
            'Permissions-Policy',
        ]
        
        for header in security_headers:
            value = response.headers.get(header)
            if value:
                print_success(f"  {header}: {value}")
                result.security_headers[header] = value
            else:
                print_error(f"  {header}: Missing")
                severity = Severity.MEDIUM
                if header in ['Strict-Transport-Security', 'Content-Security-Policy']:
                    severity = Severity.HIGH
                result.vulnerabilities.append(
                    Vulnerability("Missing Header", severity,
                                f"Missing security header: {header}", "HTTP Headers"))
        
        sensitive_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version']
        for header in sensitive_headers:
            value = response.headers.get(header)
            if value:
                print_warning(f"  {header} exposed: {value}")
                result.vulnerabilities.append(
                    Vulnerability("Information Disclosure", Severity.LOW,
                                f"Sensitive header exposed: {header}", "HTTP Headers"))
    
    def detect_technologies(self, html: str, headers) -> List[str]:
        """Detect web technologies"""
        technologies = []
        
       
        if 'Server' in headers:
            technologies.append(f"Server: {headers['Server']}")
        if 'X-Powered-By' in headers:
            technologies.append(f"Powered By: {headers['X-Powered-By']}")
        
        
        signatures = {
            'WordPress': ['wp-content', 'wp-includes', 'wordpress'],
            'Joomla': ['joomla'],
            'Drupal': ['drupal'],
            'React': ['react', 'React.create'],
            'Angular': ['ng-', 'angular'],
            'Vue.js': ['vue', '__vue__'],
            'jQuery': ['jquery'],
            'Bootstrap': ['bootstrap', 'btn btn-'],
            'PHP': ['.php', 'PHPSESSID'],
            'ASP.NET': ['asp.net', '__VIEWSTATE'],
        }
        
        html_lower = html.lower()
        for tech, patterns in signatures.items():
            for pattern in patterns:
                if pattern.lower() in html_lower:
                    technologies.append(tech)
                    break
        
        return list(set(technologies))
    
    def check_content_vulnerabilities(self, content: str, url: str, result: WebScanResult):
        """Check content for vulnerabilities"""
        import re
        
        
        comment_pattern = r'<!--.*?(password|secret|key|token|admin).*?-->'
        if re.search(comment_pattern, content, re.IGNORECASE):
            result.vulnerabilities.append(
                Vulnerability("Information Disclosure", Severity.MEDIUM,
                            "Sensitive information found in HTML comments", "HTML Source"))
        
        credential_pattern = r'(password|passwd|pwd)\s*[:=]\s*["\']?([^"\'\s]+)["\']?'
        if re.search(credential_pattern, content, re.IGNORECASE):
            result.vulnerabilities.append(
                Vulnerability("Hardcoded Credentials", Severity.CRITICAL,
                            "Potential hardcoded credentials found", "HTML/JavaScript"))
    
    def perform_directory_discovery(self, url: str, result: WebScanResult):
        """Perform directory discovery"""
        common_paths = [
            '/admin', '/login', '/wp-admin', '/administrator',
            '/phpmyadmin', '/server-status', '/backup', '/config',
            '/.git', '/.env', '/robots.txt', '/sitemap.xml',
            '/api', '/v1', '/test', '/debug',
            '/dashboard', '/uploads', '/images',
        ]
        
        parsed_url = urlparse(url)
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
        
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        
        def check_path(path):
            test_url = base_url + path
            try:
                response = requests.get(test_url, headers=headers, timeout=5, verify=False)
                
                if response.status_code < 400:
                    size = len(response.content)
                    result.directory_findings.append({
                        'path': path,
                        'status': response.status_code,
                        'size': size,
                        'content_type': response.headers.get('Content-Type', '')
                    })
                    
                    status_symbol = "?"
                    if response.status_code == 200:
                        status_symbol = "✓"
                    elif response.status_code in [301, 302]:
                        status_symbol = "↪"
                    elif response.status_code == 403:
                        status_symbol = "⛔"
                    
                    print(f"  {status_symbol} {path:30s} [{response.status_code}]")
                    
                    
                    if 'admin' in path or 'login' in path:
                        if response.status_code == 200:
                            result.vulnerabilities.append(
                                Vulnerability("Access Control", Severity.MEDIUM,
                                            f"Admin/login page accessible: {path}", path))
                
            except:
                pass
        
        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(check_path, path) for path in common_paths]
            for future in as_completed(futures):
                future.result()
        
        if not result.directory_findings:
            print("  No common directories found")
    
    def display_web_scan_results(self, result: WebScanResult):
        """Display web scan results"""
        print_header("WEB SCAN RESULTS")
        
        print_section("SUMMARY")
        print(f"  URL: {result.url}")
        print(f"  Status: {result.status}")
        print(f"  Server: {result.server}")
        print(f"  Load Time: {result.load_time:.2f}s")
        print(f"  SSL/TLS: {'✓ Valid' if result.ssl_info.get('valid') else '✗ Invalid'}")
        
        if result.technologies:
            print_section("DETECTED TECHNOLOGIES")
            for tech in result.technologies:
                print(f"  • {tech}")
        
        if result.vulnerabilities:
            print_section("VULNERABILITIES FOUND")
            
            
            by_severity = {severity: [] for severity in Severity}
            for vuln in result.vulnerabilities:
                by_severity[vuln.severity].append(vuln)
            
            for severity in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]:
                vulns = by_severity[severity]
                if vulns:
                    print(f"  {severity.value}:")
                    for vuln in vulns:
                        print(f"    • {vuln.type}: {vuln.description}")
            
            print(f"\n  Total vulnerabilities: {len(result.vulnerabilities)}")
        else:
            print_section("VULNERABILITIES")
            print_success("  No critical vulnerabilities found")
        
        if result.directory_findings:
            print_section("INTERESTING DIRECTORIES")
            for dir_finding in result.directory_findings:
                print(f"  • {dir_finding['path']} [{dir_finding['status']}]")
        
       
        print_section("SECURITY RATING")
        rating = self.calculate_security_rating(result)
        print(f"  {rating}")
    
    def calculate_security_rating(self, result: WebScanResult) -> str:
        """Calculate security rating"""
        score = 100
        
        
        for vuln in result.vulnerabilities:
            if vuln.severity == Severity.CRITICAL:
                score -= 30
            elif vuln.severity == Severity.HIGH:
                score -= 20
            elif vuln.severity == Severity.MEDIUM:
                score -= 10
            elif vuln.severity == Severity.LOW:
                score -= 5
        
        
        if not result.ssl_info.get('valid'):
            score -= 25
        
        
        score += len(result.security_headers) * 5
        
        
        score = max(0, min(100, score))
        
        if score >= 90:
            return f"EXCELLENT ({score}/100) {Fore.GREEN}██████████{Style.RESET_ALL}"
        elif score >= 75:
            return f"GOOD ({score}/100) {Fore.GREEN}████████░░{Style.RESET_ALL}"
        elif score >= 60:
            return f"FAIR ({score}/100) {Fore.YELLOW}█████░░░░░{Style.RESET_ALL}"
        elif score >= 40:
            return f"POOR ({score}/100) {Fore.RED}███░░░░░░░{Style.RESET_ALL}"
        else:
            return f"CRITICAL ({score}/100) {Fore.RED}█░░░░░░░░░{Style.RESET_ALL}"
    
    def xss_test(self):
        """XSS vulnerability test"""
        clear_screen()
        print_header("XSS VULNERABILITY TEST")
        
        target_url = get_user_input("Enter target URL with parameter (example: http://test.com/search?q=)")
        
        if not target_url:
            print_error("URL tidak boleh kosong!")
            return
        
        loading_animation("Testing for XSS vulnerabilities", 2)
        
        print_section("XSS PAYLOAD TESTING")
        
        xss_payloads = [
            "<script>alert('XSS')</script>",
            "<img src=x onerror=alert('XSS')>",
            "<svg onload=alert('XSS')>",
            "'><script>alert('XSS')</script>",
            '" onmouseover="alert(\'XSS\')"',
            "javascript:alert('XSS')",
        ]
        
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        
        vulnerable = False
        
        for i, payload in enumerate(xss_payloads, 1):
            print(f"  Testing payload {i}/{len(xss_payloads)}... ", end="", flush=True)
            
            test_url = target_url + quote(payload)
            
            try:
                response = requests.get(test_url, headers=headers, timeout=10, verify=False)
                
                
                if payload in response.text:
                    print(f"{Fore.GREEN}✓ POTENTIAL XSS{Style.RESET_ALL}")
                    vulnerable = True
                else:
                    print(f"{Fore.RED}✗{Style.RESET_ALL}")
                
            except:
                print(f"{Fore.RED}✗{Style.RESET_ALL}")
            
            time.sleep(0.5)
        
        if vulnerable:
            print_warning("\n  ⚠ POTENTIAL XSS VULNERABILITY DETECTED!")
            print_info("  Recommendation: Implement input validation and output encoding")
        else:
            print_success("\n  ✓ No obvious XSS vulnerabilities detected")
            print_info("  Note: This is a basic test, manual verification is recommended")
    
    def sql_injection_test(self):
        """SQL injection test"""
        clear_screen()
        print_header("SQL INJECTION TEST")
        
        target_url = get_user_input("Enter target URL with parameter (example: http://test.com/user?id=)")
        
        if not target_url:
            print_error("URL tidak boleh kosong!")
            return
        
        loading_animation("Testing for SQL Injection vulnerabilities", 2)
        
        print_section("SQL INJECTION TESTING")
        
        sql_payloads = [
            "'",
            "''",
            "' OR '1'='1",
            "' OR '1'='1' --",
            "' UNION SELECT null --",
            "1' AND '1'='1",
            "1' OR '1'='1",
        ]
        
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        
        
        try:
            baseline_response = requests.get(target_url + "1", headers=headers, timeout=10, verify=False)
            baseline_length = len(baseline_response.content)
        except:
            baseline_length = 0
            baseline_response = None
        
        indicators = [
            "You have an error in your SQL syntax",
            "Warning: mysql",
            "Unclosed quotation mark",
            "SQL syntax",
            "mysql_fetch",
            "PostgreSQL",
            "ORA-",
            "Microsoft OLE DB",
        ]
        
        vulnerable = False
        
        for i, payload in enumerate(sql_payloads, 1):
            print(f"  Testing payload {i}/{len(sql_payloads)}... ", end="", flush=True)
            
            test_url = target_url + quote(payload)
            
            try:
                response = requests.get(test_url, headers=headers, timeout=10, verify=False, allow_redirects=False)
                body = response.text
                
               
                sql_error = False
                for indicator in indicators:
                    if indicator.lower() in body.lower():
                        sql_error = True
                        break
                
                
                length_diff = False
                content_length = len(body)
                if baseline_length > 0 and content_length > 0:
                    diff = abs(content_length - baseline_length)
                    if diff > baseline_length * 0.5:
                        length_diff = True
                
                
                status_diff = False
                if baseline_response and response.status_code != baseline_response.status_code:
                    status_diff = True
                
                if sql_error or length_diff or status_diff:
                    print(f"{Fore.GREEN}✓ POTENTIAL SQLi{Style.RESET_ALL}")
                    vulnerable = True
                else:
                    print(f"{Fore.RED}✗{Style.RESET_ALL}")
                
            except:
                print(f"{Fore.RED}✗{Style.RESET_ALL}")
            
            time.sleep(0.8)
        
        if vulnerable:
            print_warning("\n  ⚠ POTENTIAL SQL INJECTION VULNERABILITY DETECTED!")
            print_info("  Recommendation: Use parameterized queries and input validation")
        else:
            print_success("\n  ✓ No obvious SQL injection vulnerabilities detected")
            print_info("  Note: This is a basic test, manual verification is recommended")
    
    def directory_discovery(self):
        """Directory discovery tool"""
        clear_screen()
        print_header("DIRECTORY DISCOVERY")
        
        target_url = get_user_input("Enter target URL (example: https://example.com)")
        
        if not target_url:
            print_error("URL tidak boleh kosong!")
            return
        
        loading_animation("Starting directory discovery", 2)
        
        print_section("DIRECTORY DISCOVERY RESULTS")
        
        common_paths = [
            '/admin', '/login', '/wp-admin', '/administrator',
            '/phpmyadmin', '/server-status', '/backup', '/config',
            '/.git', '/.env', '/robots.txt', '/sitemap.xml',
            '/api', '/v1', '/v2', '/test', '/debug',
            '/cgi-bin', '/bin', '/scripts', '/uploads',
            '/images', '/css', '/js', '/assets',
        ]
        
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        
        parsed_url = urlparse(target_url)
        if not parsed_url.scheme:
            parsed_url = urlparse('https://' + target_url)
        
        base_url = f"{parsed_url.scheme}://{parsed_url.netloc}"
        
        found_count = 0
        for path in common_paths:
            test_url = base_url + path
            
            try:
                response = requests.get(test_url, headers=headers, timeout=5, verify=False)
                
               
                if response.status_code in [200, 301, 302, 403]:
                    status_symbol = "?"
                    if response.status_code == 200:
                        status_symbol = "✓"
                    elif response.status_code in [301, 302]:
                        status_symbol = "↪"
                    elif response.status_code == 403:
                        status_symbol = "⛔"
                    
                    print(f"  {status_symbol} {path:40s} [{response.status_code}]")
                    found_count += 1
                
            except:
                pass
            
            time.sleep(0.1)
        
        print(f"\n  Found {found_count} accessible directories/files")
    
    def header_analysis(self):
        """Header security analysis"""
        clear_screen()
        print_header("HEADER SECURITY ANALYSIS")
        
        target_url = get_user_input("Enter target URL")
        
        if not target_url:
            print_error("URL tidak boleh kosong!")
            return
        
        loading_animation("Analyzing HTTP headers", 2)
        
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        
        try:
            response = requests.get(target_url, headers=headers, timeout=10, verify=False)
            
            print_section("HEADER ANALYSIS RESULTS")
            
            security_headers = [
                'X-Frame-Options',
                'X-Content-Type-Options',
                'X-XSS-Protection',
                'Content-Security-Policy',
                'Strict-Transport-Security',
                'Referrer-Policy',
            ]
            
            security_score = 0
            total_checks = len(security_headers)
            
            for header in security_headers:
                value = response.headers.get(header)
                if value:
                    print_success(f"  {header}: {value}")
                    security_score += 1
                else:
                    print_error(f"  {header}: MISSING")
            
            
            sensitive_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version']
            for header in sensitive_headers:
                value = response.headers.get(header)
                if value:
                    print_warning(f"  {header}: {value} (Information disclosure)")
            
            
            score_percentage = (security_score * 100) // total_checks
            
            print(f"\n  Security Headers Score: {security_score}/{total_checks} ({score_percentage}%)")
            
            if score_percentage >= 90:
                print(f"  Rating: EXCELLENT {Fore.GREEN}██████████{Style.RESET_ALL}")
            elif score_percentage >= 75:
                print(f"  Rating: GOOD {Fore.GREEN}████████░░{Style.RESET_ALL}")
            elif score_percentage >= 50:
                print(f"  Rating: FAIR {Fore.YELLOW}█████░░░░░{Style.RESET_ALL}")
            elif score_percentage >= 25:
                print(f"  Rating: POOR {Fore.RED}███░░░░░░░{Style.RESET_ALL}")
            else:
                print(f"  Rating: CRITICAL {Fore.RED}█░░░░░░░░░{Style.RESET_ALL}")
                
        except Exception as e:
            print_error(f"Header analysis failed: {e}")
    
    def ssl_scan(self):
        """SSL/TLS scan"""
        clear_screen()
        print_header("SSL/TLS SCAN")
        
        domain = get_user_input("Enter domain (example: example.com)")
        
        if not domain:
            print_error("Domain tidak boleh kosong!")
            return
        
        loading_animation(f"Scanning SSL/TLS for {domain}", 3)
        
        print_section("SSL/TLS ANALYSIS")
        
        
        ports = [443, 8443]
        
        for port in ports:
            try:
                context = ssl.create_default_context()
                context.check_hostname = False
                context.verify_mode = ssl.CERT_NONE
                
                with socket.create_connection((domain, port), timeout=10) as sock:
                    with context.wrap_socket(sock, server_hostname=domain) as ssock:
                        cert = ssock.getpeercert()
                        cipher = ssock.cipher()
                        tls_version = ssock.version()
                        
                        print_success(f"  ✓ SSL/TLS active on port {port}")
                        print(f"    ↳ Protocol: {tls_version}")
                        print(f"    ↳ Cipher Suite: {cipher[0]}")
                        
                        if cert:
                            
                            from datetime import datetime
                            
                            
                            issuer = dict(x[0] for x in cert['issuer'])
                            print(f"    ↳ Issuer: {issuer.get('organizationName', 'Unknown')}")
                            
                            
                            subject = dict(x[0] for x in cert['subject'])
                            print(f"    ↳ Subject: {subject.get('commonName', 'Unknown')}")
                            
                            
                            not_before = cert['notBefore']
                            not_after = cert['notAfter']
                            
                            
                            fmt = '%b %d %H:%M:%S %Y %Z'
                            try:
                                start = datetime.strptime(not_before, fmt)
                                end = datetime.strptime(not_after, fmt)
                                
                                print(f"    ↳ Valid from: {start.strftime('%Y-%m-%d')}")
                                print(f"    ↳ Valid until: {end.strftime('%Y-%m-%d')}")
                                
                                
                                days_left = (end - datetime.now()).days
                                if days_left < 30:
                                    print_warning(f"    ↳ ⚠ Certificate expires in {days_left} days")
                                else:
                                    print_success(f"    ↳ ✓ Certificate valid for {days_left} days")
                                    
                            except:
                                print(f"    ↳ Valid from: {not_before}")
                                print(f"    ↳ Valid until: {not_after}")
                
            except Exception as e:
                print_error(f"  ✗ No SSL/TLS on port {port}: {str(e)}")

# ============================================================================
# 4. PASSWORD GENERATOR
# ============================================================================

    def password_generator(self):
        """Password generator menu"""
        while True:
            clear_screen()
            print_header("PASSWORD GENERATOR")
            
            print(f"""
{Fore.YELLOW}[PASSWORD TOOLS]{Style.RESET_ALL}
  [1] █ GENERATE RANDOM PASSWORD
  [2] █ PASSWORD STRENGTH CHECKER
  [3] █ BACK TO MAIN MENU
""")
            
            choice = get_user_input("Pilih tool (1-3)")
            
            if choice == "1":
                self.generate_random_password()
            elif choice == "2":
                self.check_password_strength()
            elif choice == "3":
                return
            else:
                print_error("Pilihan tidak valid!")
            
            if choice != "3":
                wait_for_enter()
    
    def generate_random_password(self):
        """Generate random password"""
        clear_screen()
        print_header("RANDOM PASSWORD GENERATOR")
        
        
        length_str = get_user_input("Password length (8-64, default: 12)")
        length = 12
        if length_str:
            try:
                length = int(length_str)
                length = max(8, min(64, length))
            except:
                print_warning("Invalid length, using default 12")
        
        print(f"\n{Fore.YELLOW}[CHARACTER SETS]{Style.RESET_ALL}")
        
        
        include_upper = get_user_input("Include uppercase letters? (y/n, default: y)", "y").lower() in ['y', 'yes', '']
        include_lower = get_user_input("Include lowercase letters? (y/n, default: y)", "y").lower() in ['y', 'yes', '']
        include_numbers = get_user_input("Include numbers? (y/n, default: y)", "y").lower() in ['y', 'yes', '']
        include_symbols = get_user_input("Include symbols? (y/n, default: n)", "n").lower() in ['y', 'yes']
        
       
        charset = ""
        mandatory_chars = []
        
        if include_upper:
            charset += string.ascii_uppercase
            mandatory_chars.append(random.choice(string.ascii_uppercase))
        
        if include_lower:
            charset += string.ascii_lowercase
            mandatory_chars.append(random.choice(string.ascii_lowercase))
        
        if include_numbers:
            charset += string.digits
            mandatory_chars.append(random.choice(string.digits))
        
        if include_symbols:
            symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?/"
            charset += symbols
            mandatory_chars.append(random.choice(symbols))
        
        if not charset:
            charset = string.ascii_letters + string.digits
            mandatory_chars = ['a', 'A', '1']
        
        loading_animation("Generating secure password", 1)
        
        
        password_chars = []
        
        
        password_chars.extend(mandatory_chars)
        
        
        remaining = length - len(password_chars)
        if remaining > 0:
            password_chars.extend(random.choices(charset, k=remaining))
        
        
        random.shuffle(password_chars)
        password = ''.join(password_chars)
        
        print_section("GENERATED PASSWORD")
        print(f"  {password}")
        
        
        print_section("PASSWORD STRENGTH")
        strength = self.check_password_strength_internal(password)
        print(f"  {strength}")
        
        
        copy_choice = get_user_input("Copy to clipboard? (y/n)", "n").lower()
        if copy_choice in ['y', 'yes']:
            try:
                import pyperclip
                pyperclip.copy(password)
                print_success("Password copied to clipboard!")
            except ImportError:
                print_info("Install pyperclip: pip install pyperclip")
                print_info("Manual copy required")
    
    def check_password_strength(self):
        """Check password strength"""
        clear_screen()
        print_header("PASSWORD STRENGTH CHECKER")
        
        password = get_user_input("Enter password to check")
        
        if not password:
            print_error("Password tidak boleh kosong!")
            return
        
        loading_animation("Analyzing password strength", 1)
        
        print_section("PASSWORD ANALYSIS")
        
        
        length = len(password)
        print(f"  Length: {length} characters")
        if length < 8:
            print_warning("  ⚠ Too short (minimum 8 characters)")
        elif length >= 12:
            print_success("  ✓ Good length")
        
        
        has_upper = any(c.isupper() for c in password)
        has_lower = any(c.islower() for c in password)
        has_number = any(c.isdigit() for c in password)
        has_symbol = any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?/" for c in password)
        
        print("  Character variety: ", end="")
        variety = []
        if has_upper:
            variety.append("U")
        if has_lower:
            variety.append("L")
        if has_number:
            variety.append("N")
        if has_symbol:
            variety.append("S")
        print(''.join(variety) if variety else "None")
        
       
        common_patterns = [
            "123", "abc", "qwerty", "password", "admin", "welcome",
            "123456", "12345678", "123456789", "1234567890",
        ]
        
        lower_password = password.lower()
        has_common_pattern = False
        for pattern in common_patterns:
            if pattern in lower_password:
                print_warning(f"  ⚠ Contains common pattern: {pattern}")
                has_common_pattern = True
        
        if not has_common_pattern:
            print_success("  ✓ No common patterns detected")
        
       
        entropy = self.calculate_entropy(password)
        print(f"  Entropy: {entropy:.2f} bits")
        
       
        print_section("STRENGTH RATING")
        strength = self.check_password_strength_internal(password)
        print(f"  {strength}")
        
       
        print_section("RECOMMENDATIONS")
        if length < 12:
            print("  • Use at least 12 characters")
        if not has_upper:
            print("  • Add uppercase letters")
        if not has_lower:
            print("  • Add lowercase letters")
        if not has_number:
            print("  • Add numbers")
        if not has_symbol:
            print("  • Add symbols")
        if has_common_pattern:
            print("  • Avoid common words and patterns")
    
    def check_password_strength_internal(self, password: str) -> str:
        """Internal password strength checker"""
        score = 0
        
       
        length = len(password)
        if length >= 8:
            score += 1
        if length >= 12:
            score += 1
        if length >= 16:
            score += 1
        
        
        variety = 0
        checks = [
            lambda c: c.isupper(),
            lambda c: c.islower(),
            lambda c: c.isdigit(),
            lambda c: c in "!@#$%^&*()-_=+[]{}|;:,.<>?/"
        ]
        
        for check in checks:
            if any(check(c) for c in password):
                variety += 1
        
        score += variety
        
       
        common_patterns = [
            "123", "abc", "qwerty", "password", "admin", "welcome",
        ]
        
        lower_password = password.lower()
        for pattern in common_patterns:
            if pattern in lower_password:
                score -= 2
        
        
        if score >= 7:
            return f"STRONG {Fore.GREEN}██████████{Style.RESET_ALL} - Very secure password"
        elif score >= 5:
            return f"GOOD {Fore.GREEN}███████░░░{Style.RESET_ALL} - Reasonably secure"
        elif score >= 3:
            return f"FAIR {Fore.YELLOW}████░░░░░░{Style.RESET_ALL} - Could be stronger"
        else:
            return f"WEAK {Fore.RED}█░░░░░░░░░{Style.RESET_ALL} - Needs improvement"
    
    def calculate_entropy(self, password: str) -> float:
        """Calculate password entropy"""
        import math
        
        
        char_sets = 0
        if any(c.isupper() for c in password):
            char_sets += 26
        if any(c.islower() for c in password):
            char_sets += 26
        if any(c.isdigit() for c in password):
            char_sets += 10
        if any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?/" for c in password):
            char_sets += 32
        
        if char_sets == 0:
            char_sets = 1
        
        return math.log2(pow(char_sets, len(password)))

# ============================================================================
# 5. CRYPTOGRAPHY TOOLS
# ============================================================================

    def crypto_tools(self):
        """Cryptography tools menu"""
        while True:
            clear_screen()
            print_header("CRYPTOGRAPHY TOOLS")
            
            print(f"""
{Fore.YELLOW}[CRYPTOGRAPHY TOOLS]{Style.RESET_ALL}
  [1] █ HASH GENERATOR
  [2] █ AES ENCRYPTION/DECRYPTION
  [3] █ BASE64 ENCODE/DECODE
  [4] █ RANDOM NUMBER GENERATOR
  [5] █ BACK TO MAIN MENU
""")
            
            choice = get_user_input("Pilih tool (1-5)")
            
            if choice == "1":
                self.hash_generator()
            elif choice == "2":
                self.aes_encryption()
            elif choice == "3":
                self.base64_tools()
            elif choice == "4":
                self.random_number_generator()
            elif choice == "5":
                return
            else:
                print_error("Pilihan tidak valid!")
            
            if choice != "5":
                wait_for_enter()
    
    def hash_generator(self):
        """Hash generator"""
        clear_screen()
        print_header("HASH GENERATOR")
        
        text = get_user_input("Enter text to hash")
        
        if not text:
            print_error("Text tidak boleh kosong!")
            return
        
        loading_animation("Generating hashes", 1)
        
        print_section("HASH RESULTS")
        
        
        md5_hash = hashlib.md5(text.encode()).hexdigest()
        print(f"  MD5:    {md5_hash}")
        
        
        sha1_hash = hashlib.sha1(text.encode()).hexdigest()
        print(f"  SHA-1:  {sha1_hash}")
        
        
        sha256_hash = hashlib.sha256(text.encode()).hexdigest()
        print(f"  SHA-256: {sha256_hash}")
        
        
        sha512_hash = hashlib.sha512(text.encode()).hexdigest()
        print(f"  SHA-512: {sha512_hash}")
    
    def aes_encryption(self):
        """AES encryption/decryption menu"""
        clear_screen()
        print_header("AES ENCRYPTION/DECRYPTION")
        
        print(f"""
{Fore.YELLOW}[AES OPTIONS]{Style.RESET_ALL}
  [1] █ ENCRYPT TEXT
  [2] █ DECRYPT TEXT
  [3] █ BACK
""")
        
        choice = get_user_input("Pilih opsi (1-3)")
        
        if choice == "1":
            self.aes_encrypt_text()
        elif choice == "2":
            self.aes_decrypt_text()
        elif choice == "3":
            return
        else:
            print_error("Pilihan tidak valid!")
    
    def aes_encrypt_text(self):
        """AES encrypt text"""
        text = get_user_input("Enter text to encrypt")
        
        if not text:
            print_error("Text tidak boleh kosong!")
            return
        
        key = get_user_input("Enter encryption key (32 chars recommended)")
        
        if not key:
            print_error("Key tidak boleh kosong!")
            return
        
        loading_animation("Encrypting text", 1)
        
        try:
            
            encrypted = ""
            key_bytes = key.encode()
            text_bytes = text.encode()
            
            for i in range(len(text_bytes)):
                encrypted += chr(text_bytes[i] ^ key_bytes[i % len(key_bytes)])
            
           
            encrypted_b64 = base64.b64encode(encrypted.encode()).decode()
            
            print_section("ENCRYPTION RESULTS")
            print(f"  Encrypted (Base64): {encrypted_b64}")
            print(f"  Key: {key}")
            print_warning("  Note: Using simple XOR encryption for demo")
            print_info("  For real encryption, install: pip install cryptography")
            
        except Exception as e:
            print_error(f"Encryption failed: {e}")
    
    def aes_decrypt_text(self):
        """AES decrypt text"""
        encrypted_text = get_user_input("Enter text to decrypt (Base64)")
        
        if not encrypted_text:
            print_error("Text tidak boleh kosong!")
            return
        
        key = get_user_input("Enter decryption key")
        
        if not key:
            print_error("Key tidak boleh kosong!")
            return
        
        loading_animation("Decrypting text", 1)
        
        try:
            
            encrypted = base64.b64decode(encrypted_text).decode()
            
            
            decrypted = ""
            key_bytes = key.encode()
            encrypted_bytes = encrypted.encode()
            
            for i in range(len(encrypted_bytes)):
                decrypted += chr(encrypted_bytes[i] ^ key_bytes[i % len(key_bytes)])
            
            print_section("DECRYPTION RESULTS")
            print(f"  Decrypted text: {decrypted}")
            
        except Exception as e:
            print_error(f"Decryption failed: {e}")
    
    def base64_tools(self):
        """Base64 encode/decode menu"""
        clear_screen()
        print_header("BASE64 ENCODE/DECODE")
        
        print(f"""
{Fore.YELLOW}[BASE64 OPTIONS]{Style.RESET_ALL}
  [1] █ ENCODE TO BASE64
  [2] █ DECODE FROM BASE64
  [3] █ BACK
""")
        
        choice = get_user_input("Pilih opsi (1-3)")
        
        if choice == "1":
            self.base64_encode()
        elif choice == "2":
            self.base64_decode()
        elif choice == "3":
            return
        else:
            print_error("Pilihan tidak valid!")
    
    def base64_encode(self):
        """Base64 encode"""
        text = get_user_input("Enter text to encode")
        
        if not text:
            print_error("Text tidak boleh kosong!")
            return
        
        encoded = base64.b64encode(text.encode()).decode()
        
        print_section("BASE64 ENCODED")
        print(f"  {encoded}")
    
    def base64_decode(self):
        """Base64 decode"""
        encoded = get_user_input("Enter Base64 to decode")
        
        if not encoded:
            print_error("Text tidak boleh kosong!")
            return
        
        try:
            decoded = base64.b64decode(encoded).decode()
            
            print_section("BASE64 DECODED")
            print(f"  {decoded}")
            
        except Exception as e:
            print_error(f"Decode failed: {e}")
    
    def random_number_generator(self):
        """Random number generator"""
        clear_screen()
        print_header("RANDOM NUMBER GENERATOR")
        
        min_str = get_user_input("Minimum value (default: 1)", "1")
        max_str = get_user_input("Maximum value (default: 100)", "100")
        count_str = get_user_input("How many numbers? (1-100, default: 10)", "10")
        
        try:
            min_val = int(min_str)
            max_val = int(max_str)
            count = int(count_str)
            
            if min_val >= max_val:
                print_error("Minimum harus kurang dari maximum!")
                return
            
            count = max(1, min(100, count))
            
        except:
            print_error("Invalid input!")
            return
        
        loading_animation("Generating random numbers", 1)
        
        print_section("RANDOM NUMBERS")
        
        for i in range(count):
            random_num = random.randint(min_val, max_val)
            print(f"  {i+1:2d}. {random_num}")

# ============================================================================
# 6. SHORT LINK CHECKER
# ============================================================================

    def short_link_checker(self):
        """Short link checker"""
        clear_screen()
        print_header("SHORT LINK CHECKER")
        
        short_url = get_user_input("Enter short URL (example: bit.ly/xxxx)")
        
        if not short_url:
            print_error("URL tidak boleh kosong!")
            return
        
        
        if not short_url.startswith(('http://', 'https://')):
            short_url = 'https://' + short_url
        
        loading_animation("Analyzing short link", 2)
        
        info = self.check_short_link(short_url)
        self.display_short_link_info(info)
    
    def check_short_link(self, url: str) -> Dict:
        """Check short link"""
        info = {
            'original_url': url,
            'final_url': '',
            'redirects': 0,
            'status_code': 0,
            'is_malicious': False,
            'domain': '',
            'security_info': []
        }
        
        try:
            parsed_url = urlparse(url)
            info['domain'] = parsed_url.netloc
            
            
            shortener_domains = [
                'bit.ly', 'tinyurl.com', 'goo.gl', 'ow.ly', 'is.gd',
                'buff.ly', 'adf.ly', 'sh.st', 'bc.vc', 'ouo.io',
            ]
            
            for domain in shortener_domains:
                if domain in info['domain']:
                    info['security_info'].append(f"Known URL shortener: {domain}")
                    break
            
            
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
            }
            
            current_url = url
            max_redirects = 10
            
            for i in range(max_redirects):
                response = requests.get(current_url, headers=headers, 
                                       timeout=10, verify=False, allow_redirects=False)
                
                if i == 0:
                    info['status_code'] = response.status_code
                
               
                if response.status_code in [301, 302, 303, 307, 308]:
                    location = response.headers.get('Location', '')
                    if location:
                        info['redirects'] += 1
                        current_url = location
                        
                        if i == max_redirects - 1:
                            info['final_url'] = current_url
                            info['security_info'].append("Too many redirects, possible redirect loop")
                    else:
                        break
                else:
                    info['final_url'] = current_url
                    break
            
            
            if info['final_url']:
                final_parsed = urlparse(info['final_url'])
                
                
                try:
                    ip_address(final_parsed.netloc)
                    info['is_malicious'] = True
                    info['security_info'].append("Final URL uses IP address instead of domain name")
                except:
                    pass
                
                
                suspicious_tlds = ['.tk', '.ml', '.ga', '.cf', '.gq']
                for tld in suspicious_tlds:
                    if final_parsed.netloc.endswith(tld):
                        info['is_malicious'] = True
                        info['security_info'].append(f"Suspicious TLD: {tld}")
                        break
                
                
                if not info['final_url'].startswith('https://'):
                    info['security_info'].append("Final URL not using HTTPS")
            
            
            if info['is_malicious'] or len(info['security_info']) > 3:
                info['is_malicious'] = True
                
        except Exception as e:
            info['security_info'].append(f"Error: {str(e)}")
        
        return info
    
    def display_short_link_info(self, info: Dict):
        """Display short link information"""
        print_section("SHORT LINK ANALYSIS")
        
        print(f"  Original URL: {info['original_url']}")
        if info['final_url']:
            print(f"  Final URL: {info['final_url']}")
        print(f"  Domain: {info['domain']}")
        print(f"  Redirects: {info['redirects']}")
        print(f"  Status Code: {info['status_code']}")
        
        print(f"\n{Fore.YELLOW}[SECURITY ASSESSMENT]{Style.RESET_ALL}")
        
        if info['is_malicious']:
            print_warning("  ⚠ POTENTIALLY MALICIOUS LINK")
        else:
            print_success("  ✓ Link appears safe")
        
        if info['security_info']:
            print(f"\n{Fore.YELLOW}[SECURITY NOTES]{Style.RESET_ALL}")
            for note in info['security_info']:
                print(f"  • {note}")
        
        print(f"\n{Fore.YELLOW}[RECOMMENDATIONS]{Style.RESET_ALL}")
        if info['is_malicious']:
            print_warning("  ⛔ DO NOT CLICK THIS LINK")
            print("  • This link appears suspicious")
            print("  • It may lead to phishing or malware")
        else:
            print_success("  ✓ Link appears safe to use")
            print("  • Always be cautious with shortened links")
            print("  • Consider using a URL expander service")

# ============================================================================
# 7. DOWNLOADER - COMPLETE VERSION WITH YOUTUBE & TIKTOK
# ============================================================================

    def downloader(self):
        """Downloader menu"""
        while True:
            clear_screen()
            print_header("MEDIA & FILE DOWNLOADER")
            
            print(f"""
{Fore.YELLOW}[DOWNLOADER TOOLS]{Style.RESET_ALL}
  [1] █ DIRECT FILE DOWNLOAD
  [2] █ MEDIAFIRE DOWNLOADER
  [3] █ YOUTUBE VIDEO DOWNLOADER
  [4] █ TIKTOK VIDEO DOWNLOADER
  [5] █ UNIVERSAL VIDEO DOWNLOADER
  [6] █ BACK TO MAIN MENU
""")
            
            choice = get_user_input("Pilih tool (1-6)")
            
            if choice == "1":
                self.direct_downloader()
            elif choice == "2":
                self.mediafire_downloader()
            elif choice == "3":
                self.youtube_downloader()
            elif choice == "4":
                self.tiktok_downloader()
            elif choice == "5":
                self.universal_downloader()
            elif choice == "6":
                return
            else:
                print_error("Pilihan tidak valid!")
            
            if choice != "6":
                wait_for_enter()
    
    def direct_downloader(self):
        """Direct file download"""
        clear_screen()
        print_header("DIRECT FILE DOWNLOAD")
        
        url = get_user_input("Enter file URL")
        
        if not url:
            print_error("URL tidak boleh kosong!")
            return
        
        
        if not url.startswith(('http://', 'https://')):
            url = 'https://' + url
        
        
        filename = url.split('/')[-1]
        if '?' in filename:
            filename = filename.split('?')[0]
        if not filename or '.' not in filename:
            filename = 'downloaded_file'
        
        suggested_name = get_user_input(f"Save as (default: {filename})", filename)
        filename = suggested_name if suggested_name else filename
        
        
        try:
            self.download_file(url, filename)
            print_success(f"File berhasil didownload: {filename}")
        except Exception as e:
            print_error(f"Download failed: {e}")
    
    def download_file(self, url: str, filename: str):
        """Download file with progress bar"""
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
        }
        
        response = requests.get(url, headers=headers, stream=True, timeout=30)
        response.raise_for_status()
        
        total_size = int(response.headers.get('content-length', 0))
        
        print(f"\n{Fore.YELLOW}[DOWNLOADING]{Style.RESET_ALL}")
        print(f"  File: {filename}")
        print(f"  Size: {format_bytes(total_size)}")
        print()
        
        downloaded = 0
        start_time = time.time()
        
        with open(filename, 'wb') as f:
            for chunk in response.iter_content(chunk_size=8192):
                if chunk:
                    f.write(chunk)
                    downloaded += len(chunk)
                    
                    
                    if total_size > 0:
                        percent = (downloaded / total_size) * 100
                        bar_length = 30
                        filled = int(bar_length * downloaded // total_size)
                        bar = '█' * filled + '░' * (bar_length - filled)
                        
                        
                        elapsed = time.time() - start_time
                        if elapsed > 0:
                            speed = downloaded / elapsed
                            speed_str = format_bytes(speed) + "/s"
                        else:
                            speed_str = "N/A"
                        
                        print(f"\r  {bar} {percent:.1f}% [{format_bytes(downloaded)}/{format_bytes(total_size)}] @ {speed_str}", 
                              end='', flush=True)
        
        print(f"\n\n{Fore.GREEN}✓ Download complete!{Style.RESET_ALL}")
    
    def mediafire_downloader(self):
        """Mediafire downloader"""
        clear_screen()
        print_header("MEDIAFIRE DOWNLOADER")
        
        url = get_user_input("Enter Mediafire URL")
        
        if not url:
            print_error("URL tidak boleh kosong!")
            return
        
        loading_animation("Analyzing Mediafire page", 2)
        
        try:
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
            }
            
            response = requests.get(url, headers=headers, timeout=10)
            response.raise_for_status()
            
           
            soup = BeautifulSoup(response.text, 'html.parser')
            
            
            download_link = None
            
            
            for a in soup.find_all('a', href=True):
                href = a['href']
                if 'download' in href and 'mediafire' in href:
                    download_link = href
                    break
            
            
            if not download_link:
                download_button = soup.find('a', {'id': 'downloadButton'})
                if download_button and download_button.get('href'):
                    download_link = download_button['href']
            
            
            if not download_link:
                iframe = soup.find('iframe')
                if iframe and iframe.get('src'):
                   
                    iframe_url = iframe['src']
                    if not iframe_url.startswith('http'):
                        iframe_url = urljoin(url, iframe_url)
                    
                    iframe_response = requests.get(iframe_url, headers=headers, timeout=10)
                    iframe_soup = BeautifulSoup(iframe_response.text, 'html.parser')
                    
                    for a in iframe_soup.find_all('a', href=True):
                        if 'download' in a.text.lower():
                            download_link = a['href']
                            break
            
            if download_link:
                print_section("FILE FOUND")
                print(f"  Direct Link: {download_link}")
                
                
                filename = download_link.split('/')[-1]
                if not filename or '.' not in filename:
                    filename = 'mediafire_file.zip'
                
                confirm = get_user_input(f"Download '{filename}'? (y/n)", "y").lower()
                if confirm in ['y', 'yes']:
                    self.download_file(download_link, filename)
                else:
                    print_info("Download cancelled")
            else:
                print_error("Could not find download link")
                print_info("The file might be deleted or require password")
                
        except Exception as e:
            print_error(f"Mediafire download failed: {e}")
    
    def youtube_downloader(self):
        """YouTube Downloader"""
        clear_screen()
        print_header("YOUTUBE DOWNLOADER")
        
        print_info("Note: This uses yt-dlp (install: pip install yt-dlp)")
        print_info("      Or use online downloader option")
        
        url = get_user_input("Enter YouTube URL")
        
        if not url:
            print_error("URL tidak boleh kosong!")
            return
        
        
        try:
            import yt_dlp
            
            print(f"\n{Fore.YELLOW}[SELECT OPTION]{Style.RESET_ALL}")
            print("  [1] Use yt-dlp (recommended)")
            print("  [2] Use online downloader")
            print("  [3] Show download links only")
            
            option = get_user_input("Pilih opsi (1-3)", "1")
            
            if option == "1":
                self.youtube_ytdlp(url)
            elif option == "2":
                self.youtube_online(url)
            elif option == "3":
                self.youtube_links_only(url)
            else:
                print_error("Invalid option")
                
        except ImportError:
            print_warning("yt-dlp not installed!")
            print_info("Install: pip install yt-dlp")
            self.youtube_online(url)
    
    def youtube_ytdlp(self, url):
        """YouTube downloader using yt-dlp"""
        try:
            import yt_dlp
            
            loading_animation("Fetching video info", 2)
            
            ydl_opts = {
                'quiet': True,
                'no_warnings': True,
            }
            
            with yt_dlp.YoutubeDL(ydl_opts) as ydl:
                info = ydl.extract_info(url, download=False)
                
                print_section("VIDEO INFO")
                print(f"  Title: {info.get('title', 'Unknown')}")
                print(f"  Channel: {info.get('uploader', 'Unknown')}")
                print(f"  Duration: {info.get('duration', 0)} seconds")
                print(f"  Views: {info.get('view_count', 0):,}")
                
               
                formats = info.get('formats', [])
                
                print(f"\n{Fore.YELLOW}[AVAILABLE FORMATS]{Style.RESET_ALL}")
                
               
                video_formats = {}
                audio_formats = []
                
                for f in formats:
                    if f.get('vcodec') != 'none' and f.get('acodec') != 'none':
                        
                        res = f.get('height', 0)
                        if res:
                            if res not in video_formats:
                                video_formats[res] = []
                            video_formats[res].append(f)
                    elif f.get('acodec') != 'none' and f.get('vcodec') == 'none':
                        
                        audio_formats.append(f)
                
                
                print(f"\n  Video formats:")
                resolutions = sorted(video_formats.keys(), reverse=True)
                for i, res in enumerate(resolutions[:5], 1):  # Show top 5
                    format_list = video_formats[res]
                    if format_list:
                        best = format_list[0]
                        ext = best.get('ext', 'mp4')
                        size = best.get('filesize', 0)
                        if not size:
                            size = best.get('filesize_approx', 0)
                        
                        print(f"    [{i}] {res}p - {ext.upper()} ({format_bytes(size) if size else 'Unknown'})")
                
                
                if audio_formats:
                    print(f"\n  Audio formats:")
                    best_audio = audio_formats[0]
                    audio_ext = best_audio.get('ext', 'm4a')
                    print(f"    [A] Audio only - {audio_ext.upper()}")
                
                print(f"\n    [B] Best quality (auto)")
                
                choice = get_user_input("Pilih format (1-5, A, or B)", "B").upper()
                
                download_opts = {
                    'outtmpl': '%(title)s.%(ext)s',
                    'progress_hooks': [self.ytdlp_progress_hook],
                }
                
                if choice == 'B':
                    download_opts['format'] = 'best'
                elif choice == 'A':
                    download_opts['format'] = 'bestaudio/best'
                    download_opts['postprocessors'] = [{
                        'key': 'FFmpegExtractAudio',
                        'preferredcodec': 'mp3',
                    }]
                elif choice.isdigit() and 1 <= int(choice) <= len(resolutions):
                    selected_res = resolutions[int(choice)-1]
                    download_opts['format'] = f'best[height={selected_res}]'
                else:
                    print_error("Invalid choice")
                    return
                
                confirm = get_user_input("Start download? (y/n)", "y").lower()
                
                if confirm in ['y', 'yes']:
                    print_section("DOWNLOADING")
                    download_opts['quiet'] = False
                    download_opts['no_warnings'] = False
                    
                    with yt_dlp.YoutubeDL(download_opts) as ydl:
                        ydl.download([url])
                    
                    print_success("Download complete!")
                    
        except Exception as e:
            print_error(f"YouTube download failed: {e}")
            print_info("Trying online method...")
            self.youtube_online(url)
    
    def ytdlp_progress_hook(self, d):
        """Progress hook for yt-dlp"""
        if d['status'] == 'downloading':
            total = d.get('total_bytes') or d.get('total_bytes_estimate')
            if total:
                downloaded = d.get('downloaded_bytes', 0)
                percent = (downloaded / total) * 100
                speed = d.get('speed', 0)
                
                # Format speed
                if speed:
                    speed_str = format_bytes(speed) + "/s"
                else:
                    speed_str = "N/A"
                
                bar_length = 30
                filled = int(bar_length * downloaded // total)
                bar = '█' * filled + '░' * (bar_length - filled)
                
                print(f"\r  {bar} {percent:.1f}% @ {speed_str}", end='', flush=True)
        elif d['status'] == 'finished':
            print(f"\n  Processing...")
    
    def youtube_online(self, url):
        """Open YouTube in online downloader"""
        print_info("\nOpening online YouTube downloader...")
        
        online_services = [
            "https://en.savefrom.net/1-youtube-video-downloader-315/",
            "https://ytmp3.nu/",
            "https://y2mate.com/",
        ]
        
        print(f"\n{Fore.YELLOW}[ONLINE SERVICES]{Style.RESET_ALL}")
        for i, service in enumerate(online_services, 1):
            print(f"  [{i}] {service}")
        
        choice = get_user_input("Select service to open (1-3)", "1")
        
        try:
            import webbrowser
            
            if choice == "1":
                webbrowser.open(f"https://en.savefrom.net/1-youtube-video-downloader-315/{url}")
            elif choice == "2":
                webbrowser.open(f"https://ytmp3.nu/?url={url}")
            elif choice == "3":
                webbrowser.open(f"https://y2mate.com/youtube/{url.split('v=')[-1]}")
            else:
                webbrowser.open(f"https://en.savefrom.net/1-youtube-video-downloader-315/{url}")
            
            print_success("Opened in browser!")
            print_info("Follow instructions on the website to download")
            
        except Exception as e:
            print_error(f"Could not open browser: {e}")
            print_info(f"Manual: Copy this URL and visit online downloader: {url}")
    
    def youtube_links_only(self, url):
        """Extract YouTube download links"""
        try:
            loading_animation("Extracting download links", 2)
            
            # Use yt-dlp to get direct links
            import yt_dlp
            
            ydl_opts = {
                'quiet': True,
                'no_warnings': True,
                'format': 'best',
            }
            
            with yt_dlp.YoutubeDL(ydl_opts) as ydl:
                info = ydl.extract_info(url, download=False)
                
                print_section("DIRECT DOWNLOAD LINKS")
                print(f"  Title: {info.get('title', 'Unknown')}")
                
                formats = info.get('formats', [])
                
                print(f"\n  Available direct links:")
                
                for i, fmt in enumerate(formats[:10], 1):  # Show first 10
                    if fmt.get('url'):
                        ext = fmt.get('ext', 'unknown')
                        quality = fmt.get('format_note', 'unknown')
                        print(f"    [{i}] {quality} - {ext.upper()}")
                        print(f"        {fmt['url'][:80]}...")
                        print()
                
                print_info("Copy any link above and use with direct downloader")
                print_info("Note: Some links may expire quickly")
                
        except Exception as e:
            print_error(f"Could not extract links: {e}")
    
    def tiktok_downloader(self):
        """TikTok Downloader"""
        clear_screen()
        print_header("TIKTOK DOWNLOADER")
        
        print_info("Note: Uses public TikTok APIs")
        print_info("      Works for most public videos")
        
        url = get_user_input("Enter TikTok URL")
        
        if not url:
            print_error("URL tidak boleh kosong!")
            return
        
       
        video_id = self.extract_tiktok_id(url)
        
        if not video_id:
            print_error("Could not extract TikTok video ID")
            print_info("Make sure URL is valid (e.g., https://www.tiktok.com/@user/video/123456789)")
            return
        
        print(f"\n{Fore.YELLOW}[SELECT METHOD]{Style.RESET_ALL}")
        print("  [1] TikWM API (no watermark)")
        print("  [2] SSSTik API")
        print("  [3] Snaptik API")
        print("  [4] Try all methods")
        
        method = get_user_input("Pilih method (1-4)", "1")
        
        if method == "1":
            self.tiktok_tikwm(url, video_id)
        elif method == "2":
            self.tiktok_ssstik(url, video_id)
        elif method == "3":
            self.tiktok_snaptik(url, video_id)
        elif method == "4":
            self.tiktok_try_all(url, video_id)
        else:
            print_error("Invalid method")
    
    def extract_tiktok_id(self, url: str) -> str:
        """Extract TikTok video ID from URL"""
        patterns = [
            r'/video/(\d+)',
            r'/v/(\d+)',
            r'tiktok\.com/(?:@[\w.]+/)?video/(\d+)',
            r'(\d{19})', 
        ]
        
        for pattern in patterns:
            match = re.search(pattern, url)
            if match:
                return match.group(1)
        
        return ""
    
    def tiktok_tikwm(self, url: str, video_id: str):
        """Use TikWM API"""
        try:
            loading_animation("Connecting to TikWM API", 2)
            
            api_url = "https://www.tikwm.com/api/"
            
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Accept': 'application/json, text/plain, */*',
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
            }
            
            data = {
                'url': url,
                'count': '12',
                'cursor': '0',
                'web': '1',
                'hd': '1'
            }
            
            response = requests.post(api_url, headers=headers, data=data, timeout=30)
            
            if response.status_code == 200:
                result = response.json()
                
                if result.get('code') == 0:
                    data = result.get('data', {})
                    
                    print_section("TIKTOK VIDEO INFO")
                    print(f"  Author: {data.get('author', {}).get('nickname', 'Unknown')}")
                    print(f"  Title: {data.get('title', 'No title')[:50]}...")
                    
                    
                    video_urls = {}
                    
                    if data.get('play'):
                        video_urls['no_watermark'] = data['play']
                    if data.get('wmplay'):
                        video_urls['with_watermark'] = data['wmplay']
                    if data.get('music'):
                        video_urls['music'] = data['music']
                    
                    if not video_urls:
                        print_error("No video URLs found")
                        return
                    
                    print(f"\n{Fore.YELLOW}[AVAILABLE DOWNLOADS]{Style.RESET_ALL}")
                    
                    options = []
                    i = 1
                    
                    if 'no_watermark' in video_urls:
                        print(f"  [{i}] Video (No watermark)")
                        options.append(('no_watermark', 'tiktok_nowatermark.mp4'))
                        i += 1
                    
                    if 'with_watermark' in video_urls:
                        print(f"  [{i}] Video (With watermark)")
                        options.append(('with_watermark', 'tiktok_watermark.mp4'))
                        i += 1
                    
                    if 'music' in video_urls:
                        print(f"  [{i}] Music only")
                        options.append(('music', 'tiktok_music.mp3'))
                    
                    if not options:
                        print_error("No download options available")
                        return
                    
                    choice = get_user_input(f"Pilih download (1-{len(options)})")
                    
                    try:
                        choice_idx = int(choice) - 1
                        if 0 <= choice_idx < len(options):
                            key, filename = options[choice_idx]
                            video_url = video_urls[key]
                            
                            
                            if video_url.startswith('//'):
                                video_url = 'https:' + video_url
                            elif video_url.startswith('/'):
                                video_url = 'https://www.tikwm.com' + video_url
                            
                            print(f"\n  Download URL: {video_url[:80]}...")
                            
                            confirm = get_user_input(f"Download as '{filename}'? (y/n)", "y").lower()
                            
                            if confirm in ['y', 'yes']:
                                self.download_file(video_url, filename)
                            else:
                                print_info("Download cancelled")
                        else:
                            print_error("Invalid selection")
                    except:
                        print_error("Invalid input")
                        
                else:
                    print_error(f"API Error: {result.get('msg', 'Unknown error')}")
                    
            else:
                print_error(f"API request failed: {response.status_code}")
                
        except Exception as e:
            print_error(f"TikWM download failed: {e}")
    
    def tiktok_ssstik(self, url: str, video_id: str):
        """Use SSSTik API"""
        try:
            loading_animation("Connecting to SSSTik", 2)
            
           
            ssstik_url = "https://ssstik.io"
            
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
            }
            
           
            response = requests.get(ssstik_url, headers=headers, timeout=30)
            
            if response.status_code == 200:
                print_info("SSSTik website is accessible")
                print_info("Please visit manually:")
                print(f"  https://ssstik.io/en")
                print(f"  And paste your URL: {url}")
                
                open_browser = get_user_input("Open in browser? (y/n)", "n").lower()
                if open_browser in ['y', 'yes']:
                    import webbrowser
                    webbrowser.open("https://ssstik.io/en")
                    print_success("Opened in browser!")
                else:
                    print_info("Manual: Visit https://ssstik.io and paste your URL")
                    
            else:
                print_error("SSSTik website not accessible")
                
        except Exception as e:
            print_error(f"SSSTik failed: {e}")
    
    def tiktok_snaptik(self, url: str, video_id: str):
        """Use Snaptik API"""
        try:
            loading_animation("Connecting to Snaptik", 2)
            
            
            api_url = "https://snaptik.app/action-2022.php"
            
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36',
                'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
                'Origin': 'https://snaptik.app',
                'Referer': 'https://snaptik.app/',
            }
            
            data = {
                'url': url,
                'lang': 'en',
                'token': '',
            }
            
            response = requests.post(api_url, headers=headers, data=data, timeout=30)
            
            if response.status_code == 200:
                try:
                    result = response.json()
                    
                    if result.get('status') == 'success':
                        video_url = result.get('url', '')
                        
                        if video_url:
                            print_success("Found download link!")
                            
                            filename = "tiktok_video.mp4"
                            confirm = get_user_input(f"Download as '{filename}'? (y/n)", "y").lower()
                            
                            if confirm in ['y', 'yes']:
                                self.download_file(video_url, filename)
                        else:
                            print_error("No video URL in response")
                            
                    else:
                        print_error(f"Snaptik error: {result.get('message', 'Unknown error')}")
                        
                except json.JSONDecodeError:
                    print_error("Invalid JSON response from Snaptik")
                    print_info("Response:", response.text[:200])
                    
            else:
                print_error(f"Snaptik API failed: {response.status_code}")
                
        except Exception as e:
            print_error(f"Snaptik download failed: {e}")
    
    def tiktok_try_all(self, url: str, video_id: str):
        """Try all TikTok download methods"""
        print_info("Trying all TikTok download methods...")
        
        methods = [
            ("TikWM", self.tiktok_tikwm),
            ("Snaptik", self.tiktok_snaptik),
        ]
        
        success = False
        
        for method_name, method_func in methods:
            print(f"\n{Fore.CYAN}Trying {method_name}...{Style.RESET_ALL}")
            
            try:
                
                if method_name == "TikWM":
                    
                    test_url = f"https://www.tikwm.com/api/?url={url}"
                    response = requests.get(test_url, timeout=10)
                    if response.status_code == 200:
                        result = response.json()
                        if result.get('code') == 0:
                            print_success(f"{method_name} works!")
                            use_method = get_user_input(f"Use {method_name}? (y/n)", "y").lower()
                            if use_method in ['y', 'yes']:
                                method_func(url, video_id)
                                success = True
                                break
                
                elif method_name == "Snaptik":
                    
                    test_response = requests.get("https://snaptik.app", timeout=10)
                    if test_response.status_code == 200:
                        print_success(f"{method_name} website is accessible")
                        use_method = get_user_input(f"Use {method_name}? (y/n)", "y").lower()
                        if use_method in ['y', 'yes']:
                            method_func(url, video_id)
                            success = True
                            break
                
            except Exception as e:
                print_error(f"{method_name} failed: {str(e)[:50]}")
                continue
        
        if not success:
            print_error("\nAll TikTok methods failed!")
            print_info("Alternative options:")
            print_info("1. Use online TikTok downloader website")
            print_info("2. Use 'snaptik.app' or 'ssstik.io' manually")
            print_info("3. Try again later (APIs may be down)")
            
            online_choice = get_user_input("Open online downloader? (y/n)", "n").lower()
            if online_choice in ['y', 'yes']:
                import webbrowser
                webbrowser.open("https://snaptik.app")
                print_success("Opened Snaptik in browser!")
    
    def universal_downloader(self):
        """Universal Video Downloader for various platforms"""
        clear_screen()
        print_header("UNIVERSAL VIDEO DOWNLOADER")
        
        print_info("This tool tries to extract videos from various websites")
        print_info("Supported: YouTube, TikTok, Instagram, Facebook, Twitter, etc.")
        
        url = get_user_input("Enter video URL")
        
        if not url:
            print_error("URL tidak boleh kosong!")
            return
        
        
        platform = self.detect_video_platform(url)
        
        print(f"\n{Fore.CYAN}Detected platform: {platform}{Style.RESET_ALL}")
        
        if 'youtube' in platform or 'youtu.be' in platform:
            print_info("Redirecting to YouTube downloader...")
            self.youtube_downloader()
        elif 'tiktok' in platform:
            print_info("Redirecting to TikTok downloader...")
            self.tiktok_downloader()
        elif 'instagram' in platform:
            self.instagram_downloader(url)
        elif 'facebook' in platform or 'fb.watch' in platform:
            self.facebook_downloader(url)
        elif 'twitter' in platform or 'x.com' in platform:
            self.twitter_downloader(url)
        else:
            self.general_video_downloader(url)
    
    def detect_video_platform(self, url: str) -> str:
        """Detect video platform from URL"""
        url_lower = url.lower()
        
        if 'youtube.com' in url_lower or 'youtu.be' in url_lower:
            return 'YouTube'
        elif 'tiktok.com' in url_lower:
            return 'TikTok'
        elif 'instagram.com' in url_lower:
            return 'Instagram'
        elif 'facebook.com' in url_lower or 'fb.watch' in url_lower:
            return 'Facebook'
        elif 'twitter.com' in url_lower or 'x.com' in url_lower:
            return 'Twitter'
        elif 'vimeo.com' in url_lower:
            return 'Vimeo'
        elif 'dailymotion.com' in url_lower:
            return 'Dailymotion'
        elif 'twitch.tv' in url_lower:
            return 'Twitch'
        else:
            return 'Unknown'
    
    def instagram_downloader(self, url: str):
        """Instagram video downloader"""
        print_section("INSTAGRAM DOWNLOADER")
        
        print_info("Note: Instagram requires authentication")
        print_info("      Use online downloader instead")
        
        print(f"\n{Fore.YELLOW}[ONLINE INSTAGRAM DOWNLOADERS]{Style.RESET_ALL}")
        print("  1. https://igram.io/")
        print("  2. https://www.instadownloader.co/")
        print("  3. https://downloadgram.com/")
        
        choice = get_user_input("Open which downloader? (1-3)", "1")
        
        try:
            import webbrowser
            
            if choice == "1":
                webbrowser.open("https://igram.io/")
            elif choice == "2":
                webbrowser.open("https://www.instadownloader.co/")
            elif choice == "3":
                webbrowser.open("https://downloadgram.com/")
            else:
                webbrowser.open("https://igram.io/")
            
            print_success("Opened in browser!")
            print_info(f"Paste your URL on the website: {url}")
            
        except Exception as e:
            print_error(f"Could not open browser: {e}")
            print_info(f"Manual: Copy URL and visit online Instagram downloader")
    
    def facebook_downloader(self, url: str):
        """Facebook video downloader"""
        print_section("FACEBOOK DOWNLOADER")
        
        print_info("Note: Facebook requires authentication")
        print_info("      Use online downloader instead")
        
        print(f"\n{Fore.YELLOW}[ONLINE FACEBOOK DOWNLOADERS]{Style.RESET_ALL}")
        print("  1. https://fbdown.net/")
        print("  2. https://www.getfvid.com/")
        print("  3. https://fdownloader.com/")
        
        choice = get_user_input("Open which downloader? (1-3)", "1")
        
        try:
            import webbrowser
            
            if choice == "1":
                webbrowser.open("https://fbdown.net/")
            elif choice == "2":
                webbrowser.open("https://www.getfvid.com/")
            elif choice == "3":
                webbrowser.open("https://fdownloader.com/")
            else:
                webbrowser.open("https://fbdown.net/")
            
            print_success("Opened in browser!")
            print_info(f"Paste your URL on the website: {url}")
            
        except Exception as e:
            print_error(f"Could not open browser: {e}")
            print_info(f"Manual: Copy URL and visit online Facebook downloader")
    
    def twitter_downloader(self, url: str):
        """Twitter video downloader"""
        print_section("TWITTER DOWNLOADER")
        
        print_info("Note: Twitter/X requires authentication")
        print_info("      Use online downloader instead")
        
        print(f"\n{Fore.YELLOW}[ONLINE TWITTER DOWNLOADERS]{Style.RESET_ALL}")
        print("  1. https://twitsave.com/")
        print("  2. https://twittervideodownloader.com/")
        print("  3. https://www.savetweetvid.com/")
        
        choice = get_user_input("Open which downloader? (1-3)", "1")
        
        try:
            import webbrowser
            
            if choice == "1":
                webbrowser.open("https://twitsave.com/")
            elif choice == "2":
                webbrowser.open("https://twittervideodownloader.com/")
            elif choice == "3":
                webbrowser.open("https://www.savetweetvid.com/")
            else:
                webbrowser.open("https://twitsave.com/")
            
            print_success("Opened in browser!")
            print_info(f"Paste your URL on the website: {url}")
            
        except Exception as e:
            print_error(f"Could not open browser: {e}")
            print_info(f"Manual: Copy URL and visit online Twitter downloader")
    
    def general_video_downloader(self, url: str):
        """General video downloader for unknown sites"""
        print_section("GENERAL VIDEO DOWNLOADER")
        
        print_info("Trying to extract video from webpage...")
        
        loading_animation("Analyzing webpage", 2)
        
        try:
            headers = {
                'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36'
            }
            
            response = requests.get(url, headers=headers, timeout=10, verify=False)
            response.raise_for_status()
            
            soup = BeautifulSoup(response.text, 'html.parser')
            
            
            video_urls = []
            
            
            for video in soup.find_all('video'):
                if video.get('src'):
                    video_urls.append(video['src'])
                for source in video.find_all('source'):
                    if source.get('src'):
                        video_urls.append(source['src'])
            
           
            for meta in soup.find_all('meta'):
                if meta.get('property') in ['og:video', 'og:video:url', 'twitter:player:stream']:
                    video_url = meta.get('content', '')
                    if video_url:
                        video_urls.append(video_url)
            
            
            for iframe in soup.find_all('iframe'):
                src = iframe.get('src', '')
                if src and any(x in src for x in ['youtube', 'vimeo', 'dailymotion']):
                    video_urls.append(src)
            
            s
            video_urls = list(set(video_urls))
            
            if video_urls:
                print_success(f"Found {len(video_urls)} video link(s)!")
                
                print(f"\n{Fore.YELLOW}[VIDEO LINKS FOUND]{Style.RESET_ALL}")
                for i, video_url in enumerate(video_urls, 1):
                    print(f"  [{i}] {video_url[:80]}...")
                
                choice = get_user_input(f"Select video to download (1-{len(video_urls)})")
                
                try:
                    choice_idx = int(choice) - 1
                    if 0 <= choice_idx < len(video_urls):
                        selected_url = video_urls[choice_idx]
                        
                        
                        if not selected_url.startswith(('http://', 'https://', '//')):
                            parsed_base = urlparse(url)
                            selected_url = urljoin(f"{parsed_base.scheme}://{parsed_base.netloc}", selected_url)
                        elif selected_url.startswith('//'):
                            selected_url = 'https:' + selected_url
                        
                        print(f"\n  Full URL: {selected_url}")
                        
                        filename = "downloaded_video.mp4"
                        confirm = get_user_input(f"Download as '{filename}'? (y/n)", "y").lower()
                        
                        if confirm in ['y', 'yes']:
                            self.download_file(selected_url, filename)
                        else:
                            print_info("Download cancelled")
                    else:
                        print_error("Invalid selection")
                except:
                    print_error("Invalid input")
            else:
                print_error("No video links found on this page")
                print_info("The video might be embedded differently or require authentication")
                print_info("Try using browser developer tools (F12) to find video source")
                
        except Exception as e:
            print_error(f"Video extraction failed: {e}")

# ============================================================================
# MAIN ENTRY POINT
# ============================================================================

def main():
    """Main entry point"""
    try:
        app = NetworkSecurityAnalyzer()
        app.run()
    except KeyboardInterrupt:
        print(f"\n\n{Fore.YELLOW}[!] Program interrupted by user{Style.RESET_ALL}")
        sys.exit(0)
    except Exception as e:
        print(f"\n\n{Fore.RED}[!] Critical error: {e}{Style.RESET_ALL}")
        import traceback
        traceback.print_exc()
        sys.exit(1)

if __name__ == "__main__":
    print(f"\n{Fore.GREEN}{'='*70}{Style.RESET_ALL}")
    print(f"{Fore.YELLOW}{'Starting Network & Web Security Analyzer':^70}{Style.RESET_ALL}")
    print(f"{Fore.GREEN}{'='*70}{Style.RESET_ALL}")
    time.sleep(1)
    
    main()