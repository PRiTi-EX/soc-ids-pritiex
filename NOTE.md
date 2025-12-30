# SOC IDS Packet Sniffer – PRiTi.EX

This project is a simple Intrusion Detection System (IDS) developed in Python using the Scapy library.

It monitors live network traffic and detects:

• Suspicious port access  
• Port scanning behaviour  
• DDoS flooding attempts  

All detected alerts are logged into `alert_log.txt` and a final SOC report is generated in `report.txt`.

---

## How to Run

```bash
sudo python3 priti_sniffer.py
