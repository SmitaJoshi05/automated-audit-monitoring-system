"""Capture TCP/UDP metadata only. Run on an authorized sensor with capture permissions."""
import os
import re
import time
import ipaddress
import threading
import sys
from pathlib import Path
from uuid import uuid4
from urllib.parse import urlsplit
if not __package__:
    sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from config.environment import load_environment, SENSOR_KEYS, parse_port
if __package__:
    from .delivery import BatchDelivery
else:
    from delivery import BatchDelivery

def collector_config():
    base = os.getenv("AIMMS_API_BASE") or f"http://127.0.0.1:{parse_port(os.getenv('AIMMS_PORT'), 'AIMMS_PORT', 3000)}"
    url = urlsplit(base)
    token = os.environ.get("AIMMS_AGENT_TOKEN", "")
    if not re.fullmatch(r"[A-Za-z0-9_-]{32,256}", token) or re.match(r"(?i)^(replace|change|example|placeholder)", token):
        raise ValueError("Configure AIMMS_AGENT_TOKEN")
    if (not url.hostname or url.username or url.password or url.query or url.fragment or url.path not in ("", "/")
            or not (url.scheme == "https" or (url.scheme == "http" and url.hostname in ("127.0.0.1", "::1", "localhost")))):
        raise ValueError("Unsafe collector API URL")
    return base.rstrip("/") + "/api/network-event", token

def capture_config():
    ignored = {str(ipaddress.ip_address(ip.strip())) for ip in os.getenv("AIMMS_IGNORED_IPS", "127.0.0.1,::1").split(",") if ip.strip()}
    ports = {int(p.strip()) for p in os.getenv("AIMMS_MONITORED_PORTS", "").split(",") if p.strip()}
    if any(not 1 <= p <= 65535 for p in ports):
        raise ValueError("Invalid monitored port")
    return ignored, ports

def packet_event(pkt, ignored, ports, layers):
    IP, IPv6, TCP, UDP = layers
    if pkt.haslayer(IP):
        layer = pkt[IP]
    elif pkt.haslayer(IPv6):
        layer = pkt[IPv6]
    else:
        return
    src, dst = str(ipaddress.ip_address(layer.src)), str(ipaddress.ip_address(layer.dst))
    if src in ignored:
        return
    if pkt.haslayer(TCP):
        proto, port = "TCP", int(pkt[TCP].dport)
        flags = int(pkt[TCP].flags)
        attempt = bool(flags & 0x02) and not bool(flags & 0x10)
    elif pkt.haslayer(UDP):
        proto, port = "UDP", int(pkt[UDP].dport)
        attempt = True
    else:
        return
    if port == 0 or (ports and port not in ports):
        return
    size = len(bytes(layer))
    return {"event_id": str(uuid4()), "source_ip": src, "dest_ip": dst, "port": port,
                      "protocol": proto, "timestamp": time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime()),
                      "packet_length": size if 0 < size <= 65535 else None, "connection_attempt": attempt}

def main():
    load_environment(SENSOR_KEYS)
    import requests
    from scapy.all import sniff, IP, IPv6, TCP, UDP
    url, token = collector_config()
    ignored, ports = capture_config()
    session = requests.Session()
    session.trust_env = False
    def send(batch):
        with session.post(url, json={"events": batch}, headers={"Authorization": "Bearer " + token},
                          timeout=(3, 5), allow_redirects=False, stream=True) as response:
            return response.status_code
    delivery = BatchDelivery(send)
    def handle(pkt):
        event = packet_event(pkt, ignored, ports, (IP, IPv6, TCP, UDP))
        if event is not None:
            delivery.enqueue(event)
    worker = threading.Thread(target=delivery.run, daemon=True)
    worker.start()
    try:
        sniff(filter="tcp or udp", prn=handle, store=False, iface=os.getenv("AIMMS_CAPTURE_INTERFACE") or None)
    finally:
        delivery.stop.set()
        worker.join(timeout=10)
        if worker.is_alive():
            print("[sniffer] shutdown deadline reached; unsent events may be lost")
        else:
            session.close()

if __name__ == "__main__":
    main()
