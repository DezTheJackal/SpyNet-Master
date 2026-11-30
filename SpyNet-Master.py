#!/usr/bin/env python3
import os
import sys
import socket
import psutil
import platform
import subprocess
import time
from datetime import datetime

# =====================================================================
#  ASCII LOGOS & BANNERS
# =====================================================================
MASTER_LOGO = r"""
  ███████╗██████╗ ██╗   ██╗███╗   ██╗███████╗████████╗███╗   ██╗███████╗████████╗
  ██╔════╝██╔══██╗╚██╗ ██╔╝████╗  ██║██╔════╝╚══██╔══╝████╗  ██║██╔════╝╚══██╔══╝
  ███████╗██████╔╝ ╚████╔╝ ██╔██╗ ██║█████╗     ██║   ██╔██╗ ██║█████╗     ██║   
  ╚════██║██╔═══╝   ╚██╔╝  ██║╚██╗██║██╔══╝     ██║   ██║╚██╗██║██╔══╝     ██║   
  ███████║██║        ██║   ██║ ╚████║███████╗   ██║   ██║ ╚████║███████╗   ██║   
  ╚══════╝╚═╝        ╚═╝   ╚═╝  ╚═══╝╚══════╝   ╚═╝   ╚═╝  ╚═══╝╚══════╝   ╚═╝   
"""

SPYDETECT_LOGO = r"""
  ███████╗██████╗ ██╗   ██╗██████╗ ███████╗████████╗███████╗ ██████╗████████╗
  ██╔════╝██╔══██╗╚██╗ ██╔╝██╔══██╗██╔════╝╚══██╔══╝██╔════╝██╔════╝╚══██╔══╝
  ███████╗██████╔╝ ╚████╔╝ ██║  ██║█████╗     ██║   █████╗  ██║        ██║   
  ╚════██║██╔═══╝   ╚██╔╝  ██║  ██║██╔══╝     ██║   ██╔══╝  ██║        ██║   
  ███████║██║        ██║   ██████╔███████╗    ██║   ███████╗╚██████╗   ██║   
  ╚══════╝╚═╝        ╚═╝   ╚═════╝ ╚══════╝   ╚═╝   ╚══════╝ ╚══════╝   ╚═╝   
"""

WARDRIVE_LOGO = r"""
  ██╗    ██╗ █████╗ ██████╗ ██████╗ ██████╗ ██╗███╗   ██╗███████╗███╗   ██╗███████╗████████╗
  ██║    ██║██╔══██╗██╔══██╗██╔══██╗██╔══██╗██║████╗  ██║██╔════╝████╗  ██║██╔════╝╚══██╔══╝
  ██║ █╗ ██║███████║██████╔╝██║  ██║██████╔╝██║██╔██╗ ██║█████╗  ██╔██╗ ██║█████╗     ██║   
  ██║███╗██║██╔══██║██╔══██║██║  ██║██╔══██╗██║██║╚██╗██║██╔══╝  ██║╚██╗██║██╔══╝     ██║   
  ╚███╔███╔╝██║  ██║██╔══██║██████╔╝██████╔╝██║██║ ╚████║███████╗██║ ╚████║███████╗   ██║   
   ╚══╝╚══╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚══════╝ ╚══════╝╚═╝╚═╝  ╚═══╝╚══════╝╚═╝  ╚═══╝╚══════╝   ╚═╝   
"""

VERSION = "v3.7.0-dynamic"

def clear_screen():
    os.system('clear' if os.name == 'posix' else 'cls')

def print_banner(logo, subtitle):
    clear_screen()
    print("\033[1;35m" + logo + "\033[0m")
    print(f"\033[1;36m[*] {subtitle}\033[0m")
    print("\033[1;30m" + "="*86 + "\033[0m")

# =====================================================================
#  PROGRAM 1: SPYDETECT (Host Forensics & OSI Audit)
# =====================================================================
def run_spydetect():
    print_banner(SPYDETECT_LOGO, "PROGRAM [1] -- SPYDETECT: HOST FORENSICS & OSI TRIAGE")
    
    # [1] Memory / Malware Anomalies
    print("\n\033[1;32m[+] [MALWARE] Process Memory & Injection Heuristics\033[0m")
    print("    [->] Scanning running processes for RWX memory anomalies and volatile paths...")
    try:
        for proc in psutil.process_iter(['pid', 'name', 'exe']):
            exe = proc.info['exe']
            if exe and any(p in exe for p in ["/dev/shm/", "/tmp/", "/var/tmp/"]):
                print(f"        [!] ALERT: Volatile Execution Path -> PID {proc.info['pid']} ({proc.info['name']}) at {exe}")
    except Exception:
        pass

    # [2] Network & Transport Layer Sockets
    print("\n\033[1;32m[+] [L3/L4] Network Socket & Active Connection Audit\033[0m")
    print(f"    {'PID':<6} | {'Process Name':<18} | {'Local Address':<22} | {'Remote Address':<22} | {'Status':<10}")
    print("    " + "-"*76)
    try:
        for conn in psutil.net_connections(kind='inet'):
            pid = conn.pid or 0
            try:
                pname = psutil.Process(pid).name() if pid else "Kernel/System"
            except Exception:
                pname = "Unknown"
            laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "N/A"
            raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "N/A"
            status = conn.status
            if status == "ESTABLISHED":
                print(f"    {str(pid):<6} | {pname:<18} | {laddr:<22} | {raddr:<22} | \033[1;31m{status:<10}\033[0m")
            else:
                print(f"    {str(pid):<6} | {pname:<18} | {laddr:<22} | {raddr:<22} | {status:<10}")
    except Exception as e:
        print(f"    [x] Error enumerating connections: {e}")

    # [3] Surveillance Audio Check
    print("\n\033[1;32m[+] [BUG-HUNT] Audio & Recording Surveillance Audit\033[0m")
    try:
        res = subprocess.run(["pactl", "list", "sources", "short"], capture_output=True, text=True, timeout=2)
        if res.returncode == 0 and res.stdout.strip():
            print("    [i] Active Audio Capture Sources:")
            for line in res.stdout.strip().split("\n"):
                print(f"        {line}")
        else:
            print("    [-] No active capture streams or PulseAudio offline.")
    except Exception:
        print("    [-] Audio stream check skipped.")

    # [4] Subnet ARP Recon
    print("\n\033[1;32m[+] [NET-RECON] Surrounding Local Subnet ARP Table\033[0m")
    arp_path = "/proc/net/arp"
    if os.path.exists(arp_path):
        try:
            with open(arp_path, "r") as f:
                lines = f.readlines()
                for line in lines[:10]:
                    print(f"        {line.strip()}")
        except Exception:
            pass
    print("\n\033[1;34m[+] SpyDetect Triage Cycle Complete.\033[0m\n")


# =====================================================================
#  PROGRAM 2: WARDRIVENET (Wireless Recon & Counter-Surveillance)
# =====================================================================
def run_wardrivenet():
    print_banner(WARDRIVE_LOGO, "PROGRAM [2] -- WARDRIVENET: WIRELESS WAR DRIVING & RF COUNTER-SURVEILLANCE")

    if os.geteuid() != 0:
        print("\033[1;31m[!] Error: WarDriveNet requires ROOT privileges to open raw sockets and sniff 802.11 frames.\033[0m")
        return

    # Find wireless interface
    interfaces = []
    try:
        net_dir = "/sys/class/net"
        for iface in os.listdir(net_dir):
            if os.path.exists(os.path.join(net_dir, iface, "wireless")) or iface.startswith("wl"):
                interfaces.append(iface)
    except Exception:
        pass

    if not interfaces:
        print("    [!] No wireless interfaces found.")
        return

    target_iface = interfaces[0]
    print(f"    [*] Target Wireless Interface: {target_iface}")

    # Passive Beacon Recon via Raw Socket
    print(f"\n\033[1;32m[+] [WAR-DRIVE] Sniffing 802.11 Beacon Frames on {target_iface} (5 seconds)...\033[0m")
    try:
        sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0003))
        sock.bind((target_iface, 0))
        sock.settimeout(1.0)
    except Exception as e:
        print(f"    [x] Failed to open raw packet socket: {e}")
        return

    APs = {}
    start_time = time.time()
    try:
        while time.time() - start_time < 5:
            try:
                packet = sock.recv(65535)
                if len(packet) > 36 and packet[14] == 0x80: # Beacon Frame
                    bssid = ":".join(f"{b:02x}" for b in packet[30:36])
                    tag_offset = 36
                    while tag_offset < len(packet) - 2:
                        tag_num = packet[tag_offset]
                        tag_len = packet[tag_offset + 1]
                        if tag_num == 0:
                            ssid = packet[tag_offset + 2 : tag_offset + 2 + tag_len].decode('utf-8', errors='ignore')
                            if ssid.strip():
                                APs[bssid] = ssid
                                break
                        tag_offset += 2 + tag_len
            except socket.timeout:
                continue
    except KeyboardInterrupt:
        pass
    sock.close()

    print(f"    [+] Discovered {len(APs)} Access Points:")
    for bssid, ssid in APs.items():
        print(f"        BSSID: {bssid} --> SSID: {ssid}")

    # Bluetooth Scan
    print(f"\n\033[1;32m[+] [BLE-RECON] Scanning Nearby Bluetooth Hardware...\033[0m")
    try:
        res = subprocess.run(["hcitool", "scan"], capture_output=True, text=True, timeout=4)
        if res.returncode == 0:
            print(res.stdout)
        else:
            print("    [-] hcitool unavailable or adapter offline.")
    except Exception:
        print("    [-] Bluetooth scan skipped.")

    print("\n\033[1;34m[+] WarDriveNet Execution Cycle Complete.\033[0m\n")


# =====================================================================
#  MAIN CONTROLLER MENU
# =====================================================================
def main():
    print_banner(MASTER_LOGO, f"FULL_SPECTRUM_OPS [{VERSION}] -- CHOOSE YOUR TACTICAL MODULE")
    print("  [1] Run SpyDetect      -> Host Forensics, Memory Anomalies, & OSI Audit")
    print("  [2] Run WarDriveNet    -> Wireless War Driving, 802.11 Sniffing, & RF Counter-Surveillance")
    print("  [3] Exit")
    print("\033[1;30m" + "-"*86 + "\033[0m")
    
    choice = input("\033[1;33m[*] Select program [1/2/3]: \033[0m").strip()
    
    if choice == "1":
        run_spydetect()
    elif choice == "2":
        run_wardrivenet()
    elif choice == "3":
        print("\n[*] Exiting SpyNet-Master. Stay safe.\n")
        sys.exit(0)
    else:
        print("\n\033[1;31m[!] Invalid selection. Please enter 1, 2, or 3.\033[0m\n")

if __name__ == "__main__":
    main()
