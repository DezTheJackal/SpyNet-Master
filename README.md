# SpyNet-Master (SpyDetect & WarDriveNet)

> **Full-Spectrum Host Forensics, OSI Layer Auditing, & Wireless RF Counter-Surveillance Suite**

`SpyNet-Master` is a modular, lightweight Python-based security and reconnaissance framework built for Linux. It combines deep host-based artifact analysis with live wireless network packet sniffing and counter-surveillance tracking into a single interactive terminal tool.

---

##  Key Features

###  1. SpyDetect (Host Forensics & OSI Audit)
* **Process Memory Analysis:** Inspects running process memory maps for volatile execution paths (`/tmp`, `/dev/shm`) and suspicious execution flags (`rwx` memory segments).
* **Transport & Network Sockets:** Enumerates active IPv4/IPv6 connections, matching PIDs, executable names, and highlighting established external sockets.
* **Surveillance / Bug Hunting:** Queries active audio capture servers (PulseAudio/PipeWire) and ALSA hardware nodes to detect unauthorized recording streams.
* **Subnet Recon:** Parses local ARP tables (`/proc/net/arp`) to identify active neighbors and gateway devices on your local segment.

### 2. WarDriveNet (Wireless Recon & Counter-Surveillance)
* **Passive 802.11 Beacon Sniffing:** Binds to Layer 2 raw sockets (`AF_PACKET`) to harvest surrounding SSIDs and BSSIDs over the air.
* **Deauth / Jamming Detection:** Listens for malicious management frames to flag potential deauthentication attacks or rogue AP probes.
* **Bluetooth & BLE Recon:** Scans for nearby active Bluetooth hardware and tracking beacons.

---

## Requirements & Dependencies

* **Operating System:** Linux (Debian / Ubuntu / Kali tested)
* **Python Version:** Python 3.x
* **Python Libraries:** `psutil`
* **Privileges:** **Root (`sudo`)** is required for raw socket binding, kernel ARP parsing, and deep process memory inspection.

### Install Python Dependencies
```bash
pip install psutil
