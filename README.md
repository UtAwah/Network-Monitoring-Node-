# Security Pi - Network Monitoring device 

A Raspberry Pi Zero W configured as a network monitoring node running Linux.
Detects and alerts on unknown devices connecting to a local network.

---

## What it does

- Scans the network using ARP to discover connected devices
- Passively listens for network traffic using Scapy
- Alerts and logs any unknown devices detected
- Runs automatically every 5 minutes via cron
- Results are made viewable on a Flask web dashboard via the dashboard.py python script 

---

## Built With

- Raspberry Pi Zero W
- Raspberry Pi OS Lite (Linux)
- Python 3
- Scapy
- Flask

---

## How it Works

1. Active scan using ARP finds devices on the network
2. Passive listener captures ARP packets for 60 seconds
3. Results are merged and checked against known devices
4. Unknown devices trigger an alert and are logged

---

## Notes

Add your own device(s) MAC addresses to the `KNOWN_DEVICES` dictionary in `scan.py` before running.
