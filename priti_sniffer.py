#!/usr/bin/env python3
from scapy.all import sniff, IP, TCP, UDP
from collections import defaultdict
import time
from colorama import Fore, init

init(autoreset=True)

# ===================== CONFIG =====================
MAX_PACKETS = 500

SUSPICIOUS_PORTS = [21,22,23,25,53,80,443,445,3389]

packet_count = 0
attackers = set()

scan_tracker = defaultdict(set)
ddos_tracker = defaultdict(list)

scan_count = 0
ddos_count = 0

LOG_FILE = "alert_log.txt"

# ===================== UI =====================
print(Fore.CYAN + """
╔════════════════════════════════════════╗
║        SOC IDS Packet Sniffer          ║
║              PRiTi.EX                  ║
╚════════════════════════════════════════╝
""")

def draw_panel():
    print(Fore.CYAN + f"┌─[Packets: {packet_count}]─[Attackers: {len(attackers)}]─[Scans: {scan_count}]─[DDoS: {ddos_count}]")
    print("└─ Monitoring Live Network Traffic...\n")

draw_panel()

# ===================== ENGINE =====================
def log_alert(text):
    with open(LOG_FILE,"a") as f:
        f.write(text+"\n")

def packet_callback(packet):
    global packet_count, scan_count, ddos_count
    packet_count += 1

    if IP in packet:
        ip = packet[IP]
        dport = None

        if TCP in packet:
            dport = packet[TCP].dport
        elif UDP in packet:
            dport = packet[UDP].dport

        # Suspicious port alert
        if dport in SUSPICIOUS_PORTS:
            attackers.add(ip.src)
            msg = f"[SUSPICIOUS] {ip.src} → Port {dport}"
            print(Fore.YELLOW + msg)
            log_alert(msg)

        # Port scan detection
        scan_tracker[ip.src].add(dport)
        if len(scan_tracker[ip.src]) > 10:
            attackers.add(ip.src)
            scan_count += 1
            msg = f"[PORT-SCAN] {ip.src} scanning multiple ports"
            print(Fore.RED + msg)
            log_alert(msg)

        # DDoS flood detection
        now = time.time()
        ddos_tracker[ip.src] = [t for t in ddos_tracker[ip.src] if now - t < 1]
        ddos_tracker[ip.src].append(now)
        if len(ddos_tracker[ip.src]) > 40:
            attackers.add(ip.src)
            ddos_count += 1
            msg = f"[DDOS] {ip.src} Flooding ({len(ddos_tracker[ip.src])} packets/sec)"
            print(Fore.MAGENTA + msg)
            log_alert(msg)

    # Auto stop & report
    if packet_count >= MAX_PACKETS:
        print(Fore.GREEN + "\n[+] Capture limit reached. IDS scan finished.\n")

        with open("report.txt","w") as r:
            r.write("=== SOC IDS FINAL REPORT ===\n")
            r.write(f"Total Packets : {packet_count}\n")
            r.write(f"Unique Attackers : {len(attackers)}\n")
            r.write(f"Port Scans : {scan_count}\n")
            r.write(f"DDoS Attacks : {ddos_count}\n\n")
            for ip in attackers:
                r.write(ip+"\n")

        exit()

# ===================== START =====================
sniff(prn=packet_callback, store=False)
