#!/usr/bin/env python3
"""
 ==============================================
  Security Pi - Network Monitor
  Description: Monitors local network for unknown
               devices using both active scanning
               and passive listening methods
 ==============================================
"""
import subprocess
import datetime
import os
from scapy.all import sniff, ARP

# Known approved devices on the network
# Add your own device MAC addresses here
# Format: 'MAC address': 'device name'

KNOWN_DEVICES = {
    'xx:xx:xx:xx:xx:xx': 'Example Device 1',
    'xx:xx:xx:xx:xx:xx': 'Example Device 2'
}

# How long to passively listen in seconds
LISTEN_DURATION = 60

# Store devices found by each method
active_devices = {}
passive_devices = {}

def log_alert(ip, mac, method):
    # Log unknown device with timestamp and detection method
    timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    message = f"[ALERT] {timestamp} - Unknown device detected | IP: {ip} | MAC: {mac} | Method: {method}\n"
    print(message)
    with open('/home/pi_admin/network_monitor/alerts.log', 'a') as f:
        f.write(message)

def log_scan(message):
    # Write scan output to scan log
    timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')
    with open('/home/pi_admin/network_monitor/scan.log', 'a') as f:
        f.write(f"[{timestamp}] {message}\n")

# -----------------------------------------------
# Phase 1 - Active Scan
# -----------------------------------------------

def run_active_scan():
    # Scan network using ARP and return discovered devices
    print("Phase 1 - Running active scan...")
    result = subprocess.run(
        ['/usr/sbin/arp', '-a'],
        capture_output=True, text=True
    )
    devices = {}
    for line in result.stdout.split('\n'):
        if 'ether' in line:
            parts = line.split()
            ip = parts[1].strip('()')
            mac = parts[3]
            devices[mac] = ip
    print(f"Active scan found {len(devices)} device(s)")
    return devices

# -----------------------------------------------
# Phase 2 - Passive Listen
# -----------------------------------------------

def process_packet(packet):
    # Process each captured packet and extract MAC and IP
    if packet.haslayer(ARP):
        mac = packet[ARP].hwsrc
        ip = packet[ARP].psrc
        if mac not in passive_devices:
            passive_devices[mac] = ip
            print(f"Passive listener detected: IP: {ip} | MAC: {mac}")

def run_passive_listen():
    # Passively listen for network traffic for LISTEN_DURATION seconds
    print(f"\nPhase 2 - Passive listening for {LISTEN_DURATION} seconds...")
    sniff(prn=process_packet, store=0, timeout=LISTEN_DURATION, iface='wlan0')
    print(f"Passive listen complete. Found {len(passive_devices)} device(s)")

# -----------------------------------------------
# Phase 3 - Compare and Merge Results
# -----------------------------------------------

def compare_and_merge():
    # Combine results from both methods and remove duplicates
    print("\nPhase 3 - Comparing and merging results...")
    combined = {}

    for mac, ip in active_devices.items():
        combined[mac] = {'ip': ip, 'method': 'Active Scan'}

    for mac, ip in passive_devices.items():
        if mac in combined:
            combined[mac]['method'] = 'Both Methods'
        else:
            combined[mac] = {'ip': ip, 'method': 'Passive Listen'}

    print(f"Combined unique devices found: {len(combined)}")
    return combined

# -----------------------------------------------
# Phase 4 - Alert and Log
# -----------------------------------------------

def check_and_alert(combined_devices):
    # Check combined results against known devices and alert
    print("\nPhase 4 - Checking for unknown devices...")
    unknown_found = False

    for mac, info in combined_devices.items():
        if mac not in KNOWN_DEVICES:
            unknown_found = True
            log_alert(info['ip'], mac, info['method'])

    if not unknown_found:
        message = "All devices recognised. Network clear."
        print(message)
        log_scan(message)

# -----------------------------------------------
# Main
# -----------------------------------------------

def main():
    print("=" * 50)
    print("Security Pi - Network Monitor")
    print("=" * 50)

    # Phase 1 - Active scan
    active_results = run_active_scan()
    active_devices.update(active_results)

    # Phase 2 - Passive listen
    run_passive_listen()

    # Phase 3 - Compare and merge
    combined = compare_and_merge()

    # Phase 4 - Alert and log
    check_and_alert(combined)

    print("=" * 50)

if __name__ == "__main__":
    main()
