#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
scan_citofono.py
================

Individua il videocitofono BTicino Classe 100X / 300X sulla rete di casa e ne
elenca le porte TCP aperte, in modo NON invasivo e in SOLA LETTURA.

Cosa fa
  1. Rete: mostra IP del PC, subnet e gateway (legge la configurazione locale).
  2. Individuazione: legge la tabella ARP del PC. Se il citofono non c'e',
     invia UN datagramma UDP da 1 byte (porta 9, "discard") a ogni indirizzo
     della subnet, solo per far rispondere i dispositivi alle richieste ARP, e
     rilegge la tabella. Disattivabile con --no-sweep.
  3. Riconoscimento: prefisso MAC (OUI) BTicino / Legrand / Netatmo e nome host.
  4. Scansione: SOLO sull'IP che confermi tu. Connessioni TCP semplici
     ("connect"), con velocita' limitata. Per le porte aperte: lettura passiva
     del banner (non invia dati), handshake TLS senza credenziali per leggere il
     certificato e, solo per porte HTTP/RTSP note, una richiesta HEAD/OPTIONS.

Cosa NON fa
  Nessun login, nessuna password provata, nessun comando OpenWebNet o SIP,
  nessuna modifica al dispositivo, nessuna scansione di porte di altri
  dispositivi. Non installa nulla: usa solo la libreria standard di Python 3.8+.

Uso
  python3 scan_citofono.py                    # guidato (Windows: py scan_citofono.py)
  python3 scan_citofono.py --discover-only    # solo rete e individuazione
  python3 scan_citofono.py --quick            # solo porte note (pochi secondi)
  python3 scan_citofono.py --target 192.168.1.50
  python3 scan_citofono.py --help
"""

import argparse
import asyncio
import datetime
import ipaddress
import json
import os
import platform
import re
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import warnings

VERSIONE = "1.0"

# Prefissi MAC (OUI) dal registro IEEE, come riportato nel database "manuf"
# di Wireshark. Alcuni blocchi sono piu' corti di 24 bit (MA-M, MA-S).
OUI_PREFIXES = [
    ("000350", "BTicino S.p.A."),
    ("000474", "Legrand"),
    ("0026ec", "Legrand Home Systems"),
    ("90028a", "Shenzhen Shidean Legrand Electronic Products"),
    ("c05f87", "Legrand Intelligent Electrical (Huizhou)"),
    ("6462666", "Pass & Seymour (Legrand)"),
    ("70b3d5093", "Legrand Electric Ltd"),
    ("70ee50", "Netatmo"),
]

# Nomi host che fanno pensare a un citofono BTicino (il Classe 100X si annuncia
# di solito come "C1X-00-03-50-...", il 300X come "C3X-...").
HOST_HINT = re.compile(r"(bticino|legrand|netatmo|c1x|c3x|c100x|c300x|classe|citofon|intercom)", re.I)

# Porte note nel contesto BTicino (fonti: documentazione dei progetti community
# citati nel report) e porte comuni da provare con --quick.
KNOWN_PORTS = {
    21: "FTP (vsftpd): usato da MyHOME Suite per firmware/configurazione, di norma attivo solo durante un aggiornamento",
    22: "SSH (dropbear): sul firmware originale di norma non e' avviato; presente sui firmware modificati",
    23: "Telnet",
    53: "DNS",
    80: "HTTP",
    443: "HTTPS",
    554: "RTSP (video)",
    1883: "MQTT",
    1984: "go2rtc (API/WebRTC), tipico dei firmware modificati",
    5060: "SIP (flexisip)",
    5061: "SIP su TLS (flexisip): segnalazione delle chiamate audio/video",
    5678: "servizio interno BTicino ammesso dal firewall (scopo non documentato)",
    6554: "RTSP di c300x-controller (firmware modificato)",
    8080: "HTTP alternativo / API di c300x-controller (firmware modificato)",
    8091: "agente di ha-bticino-c300x (firmware modificato)",
    8443: "HTTPS alternativo",
    8554: "RTSP (go2rtc / bridge su firmware modificato)",
    20000: "OpenWebNet in chiaro (comandi ed eventi del bus SCS)",
    20005: "XML-OpenWebNet",
    40000: "OpenWebNet su TLS",
    40005: "XML-OpenWebNet su TLS",
    50003: "JSON-RPC su TLS-PSK: messa in servizio locale dall'app",
}
# Porte che sul dispositivo dovrebbero ascoltare solo su 127.0.0.1: se sono
# raggiungibili dalla LAN e' un'anomalia da segnalare.
INTERNAL_ONLY = {20001, 30006, 30007, 30013, 31006, 31007, 31013, 60000}
HTTP_PORTS = {80, 81, 1984, 5000, 8000, 8008, 8080, 8081, 8088, 8091, 8099, 8123, 8888, 9000, 9090}
HTTPS_PORTS = {443, 4443, 8443, 9443}
RTSP_PORTS = {554, 5554, 6554, 8554}
QUICK_EXTRA = [
    25, 81, 88, 110, 111, 135, 139, 143, 445, 502, 1080, 1194, 1900, 2000, 2323,
    3000, 3306, 3389, 4433, 4443, 5000, 5001, 5353, 5555, 6000, 7000, 7547, 7667,
    8000, 8001, 8008, 8081, 8088, 8099, 8123, 8883, 8888, 9000, 9090, 9100, 9443,
    10000, 49152, 62078,
]

SISTEMA = platform.system()  # "Windows", "Darwin" (macOS), "Linux"


# ---------------------------------------------------------------- utilita'

def sh(cmd, timeout=20):
    """Esegue un comando di sola lettura e ne restituisce l'output (o "")."""
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=timeout)
        return r.stdout or ""
    except (OSError, subprocess.SubprocessError):
        return ""


def printable(data, limit=220):
    if not data:
        return ""
    if isinstance(data, bytes):
        data = data.decode("latin-1")
    data = data.replace("\r\n", " | ").replace("\n", " | ").replace("\r", " | ")
    data = "".join(ch if 32 <= ord(ch) < 127 or ch in "àèéìòù" else "." for ch in data)
    data = data.strip(" |")
    return data[:limit] + ("..." if len(data) > limit else "")


def norm_mac(mac):
    parts = re.split(r"[:-]", mac.strip())
    return ":".join(p.zfill(2).lower() for p in parts)


def vendor_of(mac):
    h = mac.replace(":", "").lower()
    for prefix, name in OUI_PREFIXES:
        if h.startswith(prefix):
            return name
    return ""


class Report:
    """Stampa a video e conserva le righe per il file di testo."""

    def __init__(self):
        self.lines = []

    def __call__(self, text=""):
        print(text, flush=True)
        self.lines.append(text)

    def title(self, text):
        self("")
        self("=" * 78)
        self(text)
        self("=" * 78)


# ------------------------------------------------------------ 1. rete del PC

def primary_ipv4():
    """IP locale usato per uscire verso Internet (connect() UDP non invia pacchetti)."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 53))
        return s.getsockname()[0]
    except OSError:
        return None
    finally:
        s.close()


def netinfo_windows():
    script = (
        "Get-NetIPConfiguration | Where-Object { $_.IPv4Address } | ForEach-Object { "
        "[pscustomobject]@{ Alias = $_.InterfaceAlias; "
        "Addr = @($_.IPv4Address | ForEach-Object { $_.IPAddress + '/' + $_.PrefixLength }); "
        "Gw = @($_.IPv4DefaultGateway | ForEach-Object { $_.NextHop }) } } | ConvertTo-Json -Depth 4"
    )
    out = sh(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout=40)
    result = []
    try:
        data = json.loads(out) if out.strip() else []
    except ValueError:
        data = []
    if isinstance(data, dict):
        data = [data]
    for item in data:
        addrs = item.get("Addr") or []
        gws = item.get("Gw") or []
        addrs = [addrs] if isinstance(addrs, str) else addrs
        gws = [gws] if isinstance(gws, str) else gws
        for a in addrs:
            if "/" in str(a):
                ip, prefix = str(a).split("/", 1)
                result.append({"iface": item.get("Alias", ""), "ip": ip, "prefix": int(prefix),
                               "gateway": gws[0] if gws else ""})
    return result


def netinfo_macos():
    result = []
    route = sh(["route", "-n", "get", "default"])
    gw = re.search(r"gateway:\s*(\S+)", route)
    gw_if = re.search(r"interface:\s*(\S+)", route)
    current = None
    for line in sh(["ifconfig"]).splitlines():
        m = re.match(r"^(\S+?):\s", line)
        if m:
            current = m.group(1)
            continue
        m = re.search(r"\sinet (\d+\.\d+\.\d+\.\d+) netmask (0x[0-9a-fA-F]+|\d+\.\d+\.\d+\.\d+)", line)
        if m and current:
            mask = m.group(2)
            if mask.startswith("0x"):
                prefix = bin(int(mask, 16)).count("1")
            else:
                prefix = ipaddress.ip_network("0.0.0.0/" + mask).prefixlen
            result.append({"iface": current, "ip": m.group(1), "prefix": prefix,
                           "gateway": gw.group(1) if gw and gw_if and gw_if.group(1) == current else ""})
    return result


def netinfo_linux():
    result = []
    gw_by_if = {}
    out = sh(["ip", "-4", "route", "show", "default"])
    for m in re.finditer(r"default via (\S+) dev (\S+)", out):
        gw_by_if.setdefault(m.group(2), m.group(1))
    if not gw_by_if and os.path.exists("/proc/net/route"):
        with open("/proc/net/route") as f:
            next(f, None)
            for line in f:
                cols = line.split()
                if len(cols) >= 3 and cols[1] == "00000000":
                    gw_by_if.setdefault(cols[0], socket.inet_ntoa(struct.pack("<L", int(cols[2], 16))))
    out = sh(["ip", "-o", "-4", "addr", "show"])
    for m in re.finditer(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+)/(\d+)", out, re.M):
        result.append({"iface": m.group(1), "ip": m.group(2), "prefix": int(m.group(3)),
                       "gateway": gw_by_if.get(m.group(1), "")})
    if not result:  # senza il comando "ip": ioctl in sola lettura
        try:
            import fcntl
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for _, name in socket.if_nameindex():
                req = struct.pack("256s", name[:15].encode())
                try:
                    ip = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x8915, req)[20:24])    # SIOCGIFADDR
                    mask = socket.inet_ntoa(fcntl.ioctl(s.fileno(), 0x891B, req)[20:24])  # SIOCGIFNETMASK
                except OSError:
                    continue
                result.append({"iface": name, "ip": ip,
                               "prefix": ipaddress.ip_network("0.0.0.0/" + mask).prefixlen,
                               "gateway": gw_by_if.get(name, "")})
            s.close()
        except Exception:
            pass
    return result


def network_info():
    if SISTEMA == "Windows":
        items = netinfo_windows()
    elif SISTEMA == "Darwin":
        items = netinfo_macos()
    else:
        items = netinfo_linux()
    return [i for i in items if not i["ip"].startswith("127.")]


# --------------------------------------------------------- 2. individuazione

MAC_RE = r"([0-9A-Fa-f]{1,2}(?:[:-][0-9A-Fa-f]{1,2}){5})"


def read_neighbors():
    """Tabella ARP del PC: {ip: {"ip", "mac", "iface"}} senza voci multicast/broadcast."""
    raw = {}
    if SISTEMA == "Linux" and os.path.exists("/proc/net/arp"):
        with open("/proc/net/arp") as f:
            next(f, None)
            for line in f:
                cols = line.split()
                if len(cols) >= 6 and cols[2] != "0x0":
                    raw[cols[0]] = (cols[3], cols[5])
    elif SISTEMA == "Windows":
        for m in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+" + MAC_RE, sh(["arp", "-a"])):
            raw[m.group(1)] = (m.group(2), "")
    else:
        for m in re.finditer(r"\((\d+\.\d+\.\d+\.\d+)\) at " + MAC_RE + r"(?: on (\S+))?", sh(["arp", "-an"])):
            raw[m.group(1)] = (m.group(2), m.group(3) or "")
    neighbors = {}
    for ip, (mac, iface) in raw.items():
        try:
            mac = norm_mac(mac)
            first = int(mac.split(":")[0], 16)
        except ValueError:
            continue
        if mac == "00:00:00:00:00:00" or first & 1:  # vuota, multicast o broadcast
            continue
        neighbors[ip] = {"ip": ip, "mac": mac, "iface": iface}
    return neighbors


def arp_nudge(network, own_ip):
    """Un datagramma UDP da 1 byte verso la porta 9 di ogni host: serve solo a far
    partire le richieste ARP e popolare la tabella. Non e' una scansione di porte."""
    sent = 0
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        for host in network.hosts():
            h = str(host)
            if h == own_ip:
                continue
            try:
                s.sendto(b"\x00", (h, 9))
                sent += 1
            except OSError:
                pass
            time.sleep(0.004)
    finally:
        s.close()
    return sent


def reverse_dns(ips, timeout=4.0):
    """Nomi host dal DNS del router (richieste al server DNS, non ai dispositivi)."""
    names = {}

    def worker(ip):
        try:
            names[ip] = socket.gethostbyaddr(ip)[0]
        except Exception:
            names[ip] = ""

    threads = [threading.Thread(target=worker, args=(ip,), daemon=True) for ip in ips]
    for t in threads:
        t.start()
    deadline = time.time() + timeout
    for t in threads:
        t.join(max(0.0, deadline - time.time()))
    return {ip: (names.get(ip) or "") for ip in ips}


# ------------------------------------------------------------- 3. scansione

class RateLimiter:
    def __init__(self, rate):
        self.interval = 1.0 / rate if rate and rate > 0 else 0.0
        self.next = 0.0
        self.lock = asyncio.Lock()

    async def wait(self):
        if not self.interval:
            return
        async with self.lock:
            now = asyncio.get_running_loop().time()
            if self.next > now:
                await asyncio.sleep(self.next - now)
                now = self.next
            self.next = now + self.interval


async def probe_port(ip, port, timeout):
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except asyncio.TimeoutError:
        return "silenziosa"
    except ConnectionRefusedError:
        return "chiusa"
    except OSError:
        return "errore"
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1.0)
    except Exception:
        pass
    return "aperta"


async def connect_scan(ip, ports, concurrency, timeout, rate):
    queue = asyncio.Queue()
    for p in ports:
        queue.put_nowait(p)
    status = {}
    limiter = RateLimiter(rate)
    total = len(ports)
    state = {"done": 0, "last": 0.0}

    async def worker():
        while True:
            try:
                port = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            await limiter.wait()
            status[port] = await probe_port(ip, port, timeout)
            state["done"] += 1
            now = time.time()
            if now - state["last"] > 2 or state["done"] == total:
                state["last"] = now
                n_open = sum(1 for v in status.values() if v == "aperta")
                sys.stderr.write("\r  avanzamento: %d/%d porte (%d%%), aperte finora: %d   "
                                 % (state["done"], total, 100 * state["done"] // total, n_open))
                sys.stderr.flush()

    await asyncio.gather(*(worker() for _ in range(max(1, min(concurrency, total)))))
    sys.stderr.write("\n")
    return status


def raise_fd_limit(want):
    try:
        import resource
        soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        target = want if hard == resource.RLIM_INFINITY else min(want, hard)
        if soft < target:
            resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        return resource.getrlimit(resource.RLIMIT_NOFILE)[0]
    except Exception:
        return None


def parse_ports(spec):
    ports = set()
    for part in spec.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            ports.update(range(int(a), int(b) + 1))
        else:
            ports.add(int(part))
    bad = [p for p in ports if not 1 <= p <= 65535]
    if bad:
        raise ValueError("porte fuori intervallo: %s" % bad[:5])
    return sorted(ports)


# ------------------------------------------------- 4. riconoscimento servizi

def passive_banner(ip, port, wait=2.5):
    """Si connette e ascolta, senza inviare nulla."""
    try:
        with socket.create_connection((ip, port), timeout=3) as s:
            s.settimeout(wait)
            try:
                return printable(s.recv(512))
            except socket.timeout:
                return ""
    except OSError:
        return ""


def simple_request(ip, port, payload):
    try:
        with socket.create_connection((ip, port), timeout=3) as s:
            s.settimeout(3)
            s.sendall(payload.encode("ascii"))
            return printable(s.recv(1024))
    except OSError:
        return ""


def describe_name(name_tuple):
    short = {"commonName": "CN", "organizationName": "O", "organizationalUnitName": "OU",
             "countryName": "C", "localityName": "L", "stateOrProvinceName": "ST"}
    parts = []
    for rdn in name_tuple or ():
        for key, value in rdn:
            parts.append("%s=%s" % (short.get(key, key), value))
    return ", ".join(parts)


def decode_cert(pem):
    """Decodifica il certificato con il parser interno di Python (best effort)."""
    path = None
    try:
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(pem)
            path = f.name
        info = ssl._ssl._test_decode_cert(path)  # API interna, presente da anni
        return {
            "soggetto": describe_name(info.get("subject")),
            "emittente": describe_name(info.get("issuer")),
            "valido_dal": info.get("notBefore", ""),
            "valido_fino": info.get("notAfter", ""),
            "nomi_alternativi": ", ".join(v for _, v in info.get("subjectAltName", ())),
        }
    except Exception:
        return {}
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def tls_probe(ip, port, http_head=False):
    """Handshake TLS senza credenziali, solo per leggere versione e certificato."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.set_ciphers("DEFAULT:@SECLEVEL=0")  # accetta anche dispositivi datati
    except ssl.SSLError:
        pass
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version = ssl.TLSVersion.TLSv1
    except (AttributeError, ValueError):
        pass
    res = {}
    try:
        with socket.create_connection((ip, port), timeout=4) as raw:
            raw.settimeout(6)
            with ctx.wrap_socket(raw, server_hostname=None) as s:
                res["versione"] = s.version() or ""
                cipher = s.cipher()
                res["cifrario"] = cipher[0] if cipher else ""
                der = s.getpeercert(binary_form=True)
                if der:
                    pem = ssl.DER_cert_to_PEM_cert(der)
                    res["pem"] = pem
                    res.update(decode_cert(pem))
                if http_head:
                    s.sendall(("HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: scan_citofono\r\n\r\n" % ip).encode())
                    res["http"] = printable(s.recv(1024))
                else:
                    # In TLS 1.3 il rifiuto per "certificato client mancante" arriva dopo
                    # l'handshake: si ascolta un attimo, senza inviare dati.
                    s.settimeout(1.5)
                    try:
                        s.recv(1)
                    except ssl.SSLError as e:
                        if "CERTIFICATE_REQUIRED" in str(e).upper():
                            res["certificato_client_richiesto"] = True
                        else:
                            res["chiusura"] = str(e.reason or e)
                    except OSError:
                        pass
    except ssl.SSLError as e:
        res["errore"] = "handshake TLS non riuscito: %s" % (e.reason or e)
    except OSError as e:
        res["errore"] = "nessuna risposta TLS (%s)" % e.__class__.__name__
    return res


def identify_service(ip, port, do_tls):
    info = {"porta": port, "servizio_noto": KNOWN_PORTS.get(port, ""), "banner": ""}
    info["banner"] = passive_banner(ip, port)
    if info["banner"]:
        return info
    if port in RTSP_PORTS:
        info["rtsp"] = simple_request(
            ip, port, "OPTIONS rtsp://%s:%d/ RTSP/1.0\r\nCSeq: 1\r\nUser-Agent: scan_citofono\r\n\r\n" % (ip, port))
    elif port in HTTP_PORTS:
        info["http"] = simple_request(
            ip, port, "HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: scan_citofono\r\n\r\n" % ip)
    elif do_tls:
        info["tls"] = tls_probe(ip, port, http_head=port in HTTPS_PORTS)
    return info


def interpret(services, status):
    """Note di lettura, prudenti: indicano cosa verificare, non danno verdetti."""
    notes = []
    open_ports = {s["porta"] for s in services}
    # solo i campi dei certificati, non le descrizioni delle porte note
    texts = " ".join(" ".join(str((s.get("tls") or {}).get(k, "")) for k in ("soggetto", "emittente", "nomi_alternativi"))
                     for s in services).lower()
    if not open_ports:
        notes.append("Nessuna porta TCP aperta verso la LAN: il citofono parla solo con il cloud "
                     "(tipico con il firewall di serie attivo). Dalla rete locale non c'e' nulla da sfruttare.")
    if 22 in open_ports:
        notes.append("SSH (22) raggiungibile. Sul firmware originale del 100X di norma non e' avviato: se il "
                     "firmware non e' mai stato modificato, va capito perche' e' attivo. NON tentare accessi.")
    if 20000 in open_ports:
        notes.append("OpenWebNet (20000) raggiungibile dalla LAN. Sul 100X di serie, secondo i progetti community, "
                     "e' ammesso solo via USB. Il protocollo usa una password numerica, che dopo un reset torna "
                     "quella di fabbrica (pubblica): tieni il citofono in una rete separata e fidata.")
    if 21 in open_ports:
        notes.append("FTP (21) aperto: di norma si apre solo durante aggiornamenti con MyHOME Suite. Da riverificare "
                     "piu' tardi: se resta aperto e' da approfondire.")
    if open_ports & {6554, 8080, 8091, 1984, 8554}:
        notes.append("Porte tipiche di firmware modificati (c300x-controller, go2rtc, agenti per Home Assistant).")
    internal = open_ports & INTERNAL_ONLY
    if internal:
        notes.append("Porte che dovrebbero essere solo interne risultano raggiungibili: %s. Anomalia da segnalare."
                     % sorted(internal))
    if 5061 in open_ports:
        notes.append("SIP su TLS (5061): e' il canale delle chiamate verso app e cloud, normale sul firmware di serie.")
    if 50003 in open_ports:
        notes.append("50003: protocollo locale di messa in servizio usato dall'app (TLS con chiave condivisa), normale.")
    if "iotleg" in texts or "bticino" in texts or "legrand" in texts:
        notes.append("I certificati citano domini Legrand/BTicino (es. *.bs.iotleg.com): indizio della piattaforma "
                     "Door Entry (firmware 1.x). Da confermare con la versione firmware nel menu del citofono.")
    if "netatmo" in texts:
        notes.append("I certificati citano Netatmo: indizio della piattaforma Home + Security (firmware 2.x).")
    n_err = sum(1 for v in status.values() if v == "errore")
    if status and n_err > len(status) // 2:
        notes.append("Molte connessioni in errore: il dispositivo potrebbe essere spento, in standby Wi-Fi o non "
                     "raggiungibile. Riprova con --timeout 2.")
    return notes


# ----------------------------------------------------------------- interfaccia

def ask(prompt):
    try:
        return input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        print()
        return ""


def print_neighbors(neighbors, names, rep):
    """Elenco a video dei dispositivi visti (non finisce nel report salvato)."""
    rep("\nNessun dispositivo con MAC o nome riconducibili a BTicino/Legrand/Netatmo.")
    rep("Dispositivi visti nella tabella ARP (controlla anche l'elenco DHCP del router,")
    rep("o il menu Impostazioni > Wi-Fi del citofono, che mostra l'indirizzo IP):")
    for ip in sorted(neighbors, key=lambda x: tuple(int(p) for p in x.split("."))):
        n = neighbors[ip]
        print("   %-15s  %s  %s" % (ip, n["mac"], names.get(ip, "")))


def choose_target(candidates, neighbors, names, rep):
    if candidates:
        if len(candidates) == 1:
            c = candidates[0]
            ans = ask("\nScansiono le porte TCP di %s (%s)? [s/N] " % (c["ip"], c["mac"]))
            return c["ip"] if ans.lower() in ("s", "si", "sì", "y", "yes") else None
        ans = ask("\nNumero del dispositivo da scansionare (Invio per uscire): ")
        if ans.isdigit() and 1 <= int(ans) <= len(candidates):
            return candidates[int(ans) - 1]["ip"]
        return None
    print_neighbors(neighbors, names, rep)
    ans = ask("\nIP del citofono da scansionare (Invio per uscire): ")
    return ans or None


def main():
    ap = argparse.ArgumentParser(
        description="Individuazione e scansione TCP non invasiva del videocitofono BTicino Classe 100X/300X.")
    ap.add_argument("--target", help="IP del citofono (salta la scelta guidata)")
    ap.add_argument("--discover-only", action="store_true", help="solo rete e individuazione, nessuna scansione")
    ap.add_argument("--no-sweep", action="store_true", help="non inviare i pacchetti UDP di individuazione")
    ap.add_argument("--subnet", help="subnet da usare per l'individuazione, es. 192.168.1.0/24")
    ap.add_argument("--quick", action="store_true", help="solo porte note (pochi secondi) invece di 1-65535")
    ap.add_argument("--ports", default="1-65535", help="porte da provare, es. 1-1024,5061,20000 (default 1-65535)")
    ap.add_argument("--timeout", type=float, default=1.0, help="attesa per porta in secondi (default 1.0)")
    ap.add_argument("--concurrency", type=int, default=300, help="connessioni contemporanee (default 300)")
    ap.add_argument("--rate", type=float, default=500, help="nuove connessioni al secondo, 0 = senza limite (default 500)")
    ap.add_argument("--no-tls", action="store_true", help="non tentare l'handshake TLS sulle porte aperte")
    ap.add_argument("--yes", action="store_true", help="non chiedere conferma (richiede --target)")
    ap.add_argument("--out", help="cartella dei risultati (default ./risultati_scan_<data-ora>)")
    args = ap.parse_args()
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(errors="replace")
        except Exception:
            pass

    rep = Report()
    started = datetime.datetime.now()
    result = {"versione_script": VERSIONE, "data": started.isoformat(timespec="seconds"),
              "sistema": "%s %s" % (SISTEMA, platform.release())}

    # 1. rete
    rep.title("1. RETE DEL PC")
    own_ip = primary_ipv4()
    items = network_info()
    chosen = next((i for i in items if i["ip"] == own_ip), items[0] if items else None)
    for i in items:
        rep("  interfaccia %-22s IP %-15s /%-2d  gateway %s%s"
            % (i["iface"][:22], i["ip"], i["prefix"], i["gateway"] or "-",
               "   <- principale" if i is chosen else ""))
    if chosen:
        net = ipaddress.ip_interface("%s/%d" % (chosen["ip"], chosen["prefix"])).network
        rep("\n  IP del PC: %s   subnet: %s   gateway: %s" % (chosen["ip"], net, chosen["gateway"] or "-"))
    else:
        net = None
        rep("  Configurazione non letta automaticamente (IP principale: %s)." % (own_ip or "?"))
    result["pc"] = {"ip": chosen["ip"] if chosen else own_ip, "subnet": str(net) if net else "",
                    "gateway": chosen["gateway"] if chosen else "", "interfacce": items}

    sweep_net = None
    if args.subnet:
        sweep_net = ipaddress.ip_network(args.subnet, strict=False)
    elif net is not None:
        sweep_net = net if net.prefixlen >= 22 else ipaddress.ip_network("%s/24" % chosen["ip"], strict=False)
    if sweep_net is not None and not (sweep_net.is_private and sweep_net.num_addresses <= 4096):
        rep("  La subnet %s non e' privata o e' troppo grande: niente pacchetti di individuazione." % sweep_net)
        sweep_net = None

    # 2. individuazione
    target = args.target
    if not target or args.discover_only:
        rep.title("2. INDIVIDUAZIONE DEL CITOFONO")
        neighbors = read_neighbors()
        found = [n for n in neighbors.values() if vendor_of(n["mac"])]
        if not found and not args.no_sweep and sweep_net is not None:
            rep("  Tabella ARP letta (%d voci), nessun prefisso noto. Invio 1 pacchetto UDP" % len(neighbors))
            rep("  a ciascun indirizzo di %s per popolarla (nessuna porta viene scansionata)..." % sweep_net)
            sent = arp_nudge(sweep_net, chosen["ip"] if chosen else "")
            time.sleep(3)
            neighbors = read_neighbors()
            rep("  Pacchetti inviati: %d. Voci nella tabella ARP ora: %d." % (sent, len(neighbors)))
        names = reverse_dns(list(neighbors))
        candidates = []
        for ip, n in neighbors.items():
            vend = vendor_of(n["mac"])
            host = names.get(ip, "")
            if vend or HOST_HINT.search(host):
                candidates.append({"ip": ip, "mac": n["mac"], "produttore": vend or "?", "nome_host": host})
        candidates.sort(key=lambda c: (c["produttore"] == "?", tuple(int(p) for p in c["ip"].split("."))))
        result["candidati"] = candidates
        result["dispositivi_visti"] = len(neighbors)
        if candidates:
            rep("\n  Candidati trovati (su %d dispositivi nella tabella ARP):" % len(neighbors))
            for k, c in enumerate(candidates, 1):
                rep("   [%d] %-15s  %s  %-32s %s" % (k, c["ip"], c["mac"], c["produttore"][:32], c["nome_host"]))
        if args.discover_only:
            if not candidates:
                print_neighbors(neighbors, names, rep)
            save_results(args, rep, result, started)
            return 0
        if not target:
            if not sys.stdin.isatty():
                rep("\nNessun terminale interattivo: rilancia con --target <IP>.")
                save_results(args, rep, result, started)
                return 2
            target = choose_target(candidates, neighbors, names, rep)
        if not target:
            rep("\nNessuna scansione eseguita.")
            save_results(args, rep, result, started)
            return 0
    else:
        neighbors = read_neighbors()

    # controlli di sicurezza sull'obiettivo
    try:
        tip = ipaddress.ip_address(target)
    except ValueError:
        rep("IP non valido: %s" % target)
        return 2
    if tip.version != 4 or not (tip.is_private or tip.is_link_local):
        rep("Per prudenza lo script scansiona solo indirizzi IPv4 privati della rete di casa: %s non lo e'." % tip)
        return 2
    if net is not None and tip not in net:
        rep("Attenzione: %s non appartiene alla subnet del PC (%s)." % (tip, net))
    if args.target and not args.yes:
        ans = ask("\nScansiono SOLO %s? [s/N] " % target)
        if ans.lower() not in ("s", "si", "sì", "y", "yes"):
            rep("Nessuna scansione eseguita.")
            return 0
    n = neighbors.get(target)
    result["obiettivo"] = {"ip": target, "mac": n["mac"] if n else "", "produttore": vendor_of(n["mac"]) if n else ""}

    # 3. scansione porte
    ports = sorted(set(KNOWN_PORTS) | INTERNAL_ONLY | set(QUICK_EXTRA)) if args.quick else parse_ports(args.ports)
    # porte note per prime, cosi' i risultati utili arrivano subito
    priority = set(KNOWN_PORTS) | INTERNAL_ONLY
    ports.sort(key=lambda p: (p not in priority, p))
    limit = raise_fd_limit(args.concurrency + 256)
    concurrency = args.concurrency
    if limit:
        concurrency = max(16, min(concurrency, limit - 128))
    rep.title("3. SCANSIONE TCP DI %s" % target)
    rep("  %d porte, connessioni TCP semplici (nessun login), timeout %.1fs, max %d contemporanee, %s."
        % (len(ports), args.timeout, concurrency,
           ("max %d nuove/s" % args.rate) if args.rate and args.rate > 0 else "nessun limite di velocita'"))
    if len(ports) > 5000:
        worst = concurrency / max(args.timeout, 0.05)
        best = 3000.0
        if args.rate and args.rate > 0:
            worst, best = min(worst, args.rate), args.rate
        rep("  Durata indicativa: da %d a %d minuti."
            % (max(1, round(len(ports) / best / 60)), max(1, int(len(ports) / worst / 60 + 0.99))))
    t0 = time.time()
    status = asyncio.run(connect_scan(target, ports, concurrency, args.timeout, args.rate))
    # seconda passata piu' lenta sulle porte note rimaste senza risposta
    retry = [p for p in priority if status.get(p) in ("silenziosa", "errore")]
    if retry:
        again = asyncio.run(connect_scan(target, retry, 16, max(3.0, args.timeout * 3), 50))
        status.update({p: v for p, v in again.items() if v == "aperta" or status.get(p) == "errore"})
    elapsed = time.time() - t0
    open_ports = sorted(p for p, v in status.items() if v == "aperta")
    counts = {k: sum(1 for v in status.values() if v == k) for k in ("aperta", "chiusa", "silenziosa", "errore")}
    rep("  Completata in %.0f s: aperte %d, chiuse %d, senza risposta (filtrate) %d, errori %d."
        % (elapsed, counts["aperta"], counts["chiusa"], counts["silenziosa"], counts["errore"]))
    if SISTEMA == "Windows":
        rep("  (Su Windows una porta chiusa puo' apparire 'senza risposta': conta solo l'elenco delle aperte.)")

    # 4. servizi
    rep.title("4. SERVIZI SULLE PORTE APERTE")
    services = []
    outdir = results_dir(args, started)
    for p in open_ports:
        info = identify_service(target, p, not args.no_tls)
        services.append(info)
        rep("\n  Porta %d/tcp APERTA%s" % (p, ("  - " + info["servizio_noto"]) if info["servizio_noto"] else ""))
        if p in INTERNAL_ONLY:
            rep("    ATTENZIONE: questa porta dovrebbe essere raggiungibile solo dall'interno del dispositivo.")
        if info.get("banner"):
            rep("    banner: %s" % info["banner"])
        if info.get("http"):
            rep("    risposta HTTP: %s" % info["http"])
        if info.get("rtsp"):
            rep("    risposta RTSP: %s" % info["rtsp"])
        tls = info.get("tls")
        if tls:
            if tls.get("errore"):
                rep("    TLS: %s" % tls["errore"])
            else:
                rep("    TLS: %s %s" % (tls.get("versione", ""), tls.get("cifrario", "")))
                for key in ("soggetto", "emittente", "nomi_alternativi", "valido_fino"):
                    if tls.get(key):
                        rep("      %-17s %s" % (key.replace("_", " ") + ":", tls[key]))
                if tls.get("certificato_client_richiesto"):
                    rep("      il server accetta solo client con certificato (TLS reciproco)")
                if tls.get("http"):
                    rep("      risposta HTTPS: %s" % tls["http"])
                if tls.get("pem"):
                    with open(os.path.join(outdir, "certificato_porta_%d.pem" % p), "w") as f:
                        f.write(tls["pem"])
                    del tls["pem"]
        if not any(info.get(k) for k in ("banner", "http", "rtsp")) and not (tls and not tls.get("errore")):
            rep("    nessun banner (il servizio attende che sia il client a parlare)")
    if not open_ports:
        rep("  Nessuna porta TCP aperta.")

    rep.title("5. NOTE DI LETTURA")
    notes = interpret(services, status)
    for note in notes:
        rep("  - " + note)
    rep("\n  Incolla questo riepilogo (o il file report.txt) nella conversazione per l'analisi.")
    result["scansione"] = {"porte_provate": len(ports), "durata_s": round(elapsed), "conteggi": counts,
                           "aperte": open_ports, "timeout_s": args.timeout}
    result["servizi"] = services
    result["note"] = notes
    save_results(args, rep, result, started)
    return 0


def results_dir(args, started):
    outdir = args.out or os.path.join(os.getcwd(), "risultati_scan_" + started.strftime("%Y%m%d-%H%M%S"))
    os.makedirs(outdir, exist_ok=True)
    return outdir


def save_results(args, rep, result, started):
    outdir = results_dir(args, started)
    with open(os.path.join(outdir, "report.txt"), "w", encoding="utf-8") as f:
        f.write("\n".join(rep.lines) + "\n")
    with open(os.path.join(outdir, "report.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, ensure_ascii=False, indent=2)
    print("\nRisultati salvati in: %s" % outdir)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nInterrotto dall'utente.")
        sys.exit(130)
