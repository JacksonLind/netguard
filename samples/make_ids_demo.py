"""Generate samples/ids_demo.pcap: synthetic traffic that trips NetGuard's IDS rules.

All addresses are private (RFC 1918) or documentation ranges (RFC 5737), so
nothing here describes a real host.

    python samples/make_ids_demo.py
"""
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, Ether, Raw, wrpcap

GW, GW_MAC, FAKE_MAC = "192.168.1.1", "aa:bb:cc:00:00:01", "de:ad:be:ef:00:66"
HOST, HOST_MAC = "192.168.1.10", "aa:bb:cc:00:00:10"
WEB = "192.168.1.20"
ATTACKER = "203.0.113.66"
EXT = "198.51.100.7"

t = 1_766_000_000.0
pkts = []


def add(p, dt=0.05):
    global t
    t += dt
    p.time = t
    pkts.append(p)


def eth(src=HOST_MAC, dst=GW_MAC):
    return Ether(src=src, dst=dst)


# Normal background traffic
add(eth() / ARP(op=1, psrc=HOST, pdst=GW, hwsrc=HOST_MAC))
add(eth(GW_MAC, HOST_MAC) / ARP(op=2, psrc=GW, pdst=HOST, hwsrc=GW_MAC, hwdst=HOST_MAC))
add(eth() / IP(src=HOST, dst="9.9.9.9") / UDP(sport=53001, dport=53) / DNS(rd=1, qd=DNSQR(qname="example.org")))
add(eth() / IP(src=HOST, dst=EXT) / TCP(sport=50100, dport=443, flags="S"))
add(eth(GW_MAC, HOST_MAC) / IP(src=EXT, dst=HOST) / TCP(sport=443, dport=50100, flags="SA"))
add(eth() / IP(src=HOST, dst=EXT) / ICMP())

# Port scan: SYNs to 20 ports
for port in [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 1433, 3306, 3389, 5432, 5900, 8080, 8443]:
    add(eth(FAKE_MAC) / IP(src=ATTACKER, dst=WEB) / TCP(sport=40000 + port, dport=port, flags="S"), 0.02)

# XMAS scan probe
add(eth(FAKE_MAC) / IP(src=ATTACKER, dst=WEB) / TCP(sport=41999, dport=80, flags="FPU"))

# SSH brute force: 22 connection attempts
for i in range(22):
    add(eth(FAKE_MAC) / IP(src=ATTACKER, dst=WEB) / TCP(sport=42000 + i, dport=22, flags="S"), 0.3)

# SQL injection and XSS against the web server
add(eth(FAKE_MAC) / IP(src=ATTACKER, dst=WEB) / TCP(sport=43001, dport=80, flags="PA")
    / Raw(b"GET /items?id=1%20UNION SELECT username,password FROM users-- HTTP/1.1\r\nHost: shop.lan\r\n\r\n"))
add(eth(FAKE_MAC) / IP(src=ATTACKER, dst=WEB) / TCP(sport=43002, dport=80, flags="PA")
    / Raw(b"GET /search?q=<script>alert(1)</script> HTTP/1.1\r\nHost: shop.lan\r\n\r\n"))

# Cleartext FTP login
add(eth() / IP(src=HOST, dst=WEB) / TCP(sport=44001, dport=21, flags="PA") / Raw(b"USER demo\r\n"))
add(eth() / IP(src=HOST, dst=WEB) / TCP(sport=44001, dport=21, flags="PA") / Raw(b"PASS hunter2\r\n"))

# DNS tunnelling: very long query name
label = "a3f9c2e17b6d4058" * 6
add(eth() / IP(src=HOST, dst="9.9.9.9") / UDP(sport=53002, dport=53)
    / DNS(rd=1, qd=DNSQR(qname=f"{label[:60]}.{label[60:]}.exfil.example")))

# ARP spoofing: a second MAC claims the gateway's IP
add(eth(FAKE_MAC, "ff:ff:ff:ff:ff:ff") / ARP(op=2, psrc=GW, hwsrc=FAKE_MAC, pdst=HOST))

out = Path(__file__).with_name("ids_demo.pcap")
wrpcap(str(out), pkts)
print(f"wrote {len(pkts)} packets to {out}")
