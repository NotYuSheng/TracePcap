#!/usr/bin/env python3
"""Generate small_office.pcap: a small office with several networks, for the network map layout.

One router serves four VLANs. Three of them hand out addresses by DHCP, each with its own domain;
the server VLAN is statically addressed, so no DHCP describes it:

- VLAN 10  staff.office.example    10.20.10.0/24  laptops (Dell, Apple), staff phones
- VLAN 20  guest.office.example    10.20.20.0/24  visitors' phones; one joins halfway through
- VLAN 30  devices.office.example  10.20.30.0/24  printers (HP), cameras (Hikvision), a NAS (Synology)
- VLAN 40  servers, static         10.20.40.0/24  DNS 10.20.40.53, file server, domain controller

Traffic that fills each part of the map:
- DHCP for every client (hostname, domain, lease), so devices land in their network.
- DNS lookups through 10.20.40.53 with answers, then HTTPS to the answered addresses, so internet
  hosts have names and group by domain (google.com, github.com, office365.com, example.co.uk…).
- Between VLANs: laptops to the file server (SMB) and printers (IPP), cameras to the NAS (RTSP).
- mDNS from the phones, and DHCP's 0.0.0.0 / 255.255.255.255, for the broadcast group.

The capture runs 30 minutes, so the time axis has something to play: the guest phone appears at
15 minutes, and the cameras only start recording at 5.

With --showcase it writes office_showcase.pcap instead (the README hero): the same office, plus
the things the map is best at showing:
- one address, two devices: Galaxy-A55 releases 10.20.20.51 at 14:30 and Visitors-iPhone is given it;
- one device, two addresses: LAPTOP-CHLOE renews onto 10.20.10.33 at 18:20;
- a client nobody answers: a Raspberry Pi on the devices VLAN asks for an address, again and again;
- something to flag: the visitor's phone logs in to the entrance camera over telnet;
- something on every Artifacts section (#1528), between hosts the office already has:
  - TLS 1.2 handshakes to sites it browses (server names and certificates, from a made-up
    "Sample Web CA"), and the NAS's own self-signed certificate, which has expired;
  - plain-HTTP downloads from the CDN: a printer driver (.zip), a printer's firmware check, a
    curl call that 404s (web requests, user agents, an extracted file);
  - logins in the clear: LAPTOP-BEN's FTP login to the file server; the NAS's web page tried
    with admin:admin (refused) then with Anna's account (accepted); a printer's scan-to-email over
    SMTP AUTH LOGIN to the office's mail relay (10.20.40.25), whose email and its attachment are
    extracted too;
  - a mistyped name the DNS server can't resolve (NXDOMAIN).
  Every account, password and certificate is made up.
"""
import base64
import io
import os
import sys
import zipfile
from datetime import datetime, timezone

from scapy.all import wrpcap
from scapy.layers.dhcp import BOOTP, DHCP
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import ARP, Dot1Q, Ether

ROUTER_MAC = "00:1b:21:c0:00:01"
T0 = datetime(2026, 11, 14, 9, 0, tzinfo=timezone.utc).timestamp()

VLANS = {
    10: {"net": "10.20.10", "domain": "staff.office.example", "lease": 28800, "clients": [
        ("f8:bc:12:a0:00:01", 21, "LAPTOP-ANNA", 0),
        ("f8:bc:12:a0:00:02", 22, "LAPTOP-BEN", 0),
        ("f8:bc:12:a0:00:03", 23, "LAPTOP-CHLOE", 60),
        ("a4:83:e7:a0:00:04", 24, "Davids-MacBook-Pro", 120),
        ("a4:83:e7:a0:00:05", 25, "Annas-iPhone", 30),
        ("8c:71:f8:a0:00:06", 26, "Galaxy-S24-Ben", 90),
    ]},
    20: {"net": "10.20.20", "domain": "guest.office.example", "lease": 3600, "clients": [
        ("8c:71:f8:b0:00:01", 51, "Galaxy-A55", 200),
        ("a4:83:e7:b0:00:02", 52, "Visitors-iPhone", 900),
    ]},
    30: {"net": "10.20.30", "domain": "devices.office.example", "lease": 86400, "clients": [
        ("3c:d9:2b:c0:00:01", 31, "HP-LaserJet-2F", 0),
        ("3c:d9:2b:c0:00:02", 32, "HP-LaserJet-3F", 0),
        ("44:19:b6:c0:00:03", 41, "CAM-ENTRANCE", 300),
        ("44:19:b6:c0:00:04", 42, "CAM-CARPARK", 300),
        ("00:11:32:c0:00:05", 50, "NAS-OFFICE", 0),
    ]},
}
SERVERS = {  # VLAN 40, static
    "dns": ("00:50:56:d0:00:53", "10.20.40.53"),
    "files": ("00:50:56:d0:00:10", "10.20.40.10"),
    "dc": ("00:50:56:d0:00:11", "10.20.40.11"),
}
SITES = [  # name -> address answered by DNS
    ("www.google.com", "142.250.4.100"),
    ("mail.google.com", "142.250.4.101"),
    ("api.github.com", "140.82.112.6"),
    ("github.com", "140.82.112.3"),
    ("outlook.office365.com", "52.97.1.20"),
    ("teams.microsoft.com", "52.113.194.1"),
    ("cdn.example.co.uk", "93.184.216.50"),
    ("www.bbc.co.uk", "151.101.0.81"),
]

SHOWCASE = "--showcase" in sys.argv
if SHOWCASE:
    # The office's own mail relay, which the printers' scan-to-email goes through.
    SERVERS["mail"] = ("00:50:56:d0:00:25", "10.20.40.25")
    # The visitor's phone is given the address Galaxy-A55 released, instead of its own.
    VLANS[20]["clients"][1] = ("a4:83:e7:b0:00:02", 51, "Visitors-iPhone", 900)
# Showcase: when a client stops (it released its address, or moved off it), in seconds.
ENDS = {"Galaxy-A55": 870, "LAPTOP-CHLOE": 1100} if SHOWCASE else {}

pkts = []
ports = iter(range(40000, 65000))


def add(vlan, p, t):
    eth = p[Ether]
    p = Ether(src=eth.src, dst=eth.dst) / Dot1Q(vlan=vlan) / eth.payload
    p.time = T0 + t
    pkts.append(p)


def tcp_flow(vlan, smac, sip, dmac, dip, dport, t, n=3):
    """A short TCP exchange: handshake plus a few data packets each way."""
    sport = next(ports)
    add(vlan, Ether(src=smac, dst=dmac) / IP(src=sip, dst=dip) / TCP(sport=sport, dport=dport, flags="S"), t)
    add(vlan, Ether(src=dmac, dst=smac) / IP(src=dip, dst=sip) / TCP(sport=dport, dport=sport, flags="SA"), t + 0.02)
    for k in range(n):
        add(vlan, Ether(src=smac, dst=dmac) / IP(src=sip, dst=dip) / TCP(sport=sport, dport=dport, flags="PA") / (b"q" * 200), t + 0.05 + k * 0.1)
        add(vlan, Ether(src=dmac, dst=smac) / IP(src=dip, dst=sip) / TCP(sport=dport, dport=sport, flags="PA") / (b"r" * 1200), t + 0.08 + k * 0.1)


# Servers announce themselves.
for i, (mac, ip) in enumerate(SERVERS.values()):
    add(40, Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc=mac, psrc=ip, pdst=ip), 0.5 + i * 0.1)

for vlan, cfg in VLANS.items():
    gw = f"{cfg['net']}.1"
    add(vlan, Ether(src=ROUTER_MAC, dst="ff:ff:ff:ff:ff:ff") / ARP(op=2, hwsrc=ROUTER_MAC, psrc=gw, pdst=gw), 1)
    for c_i, (mac, host, name, start) in enumerate(cfg["clients"]):
        ip = f"{cfg['net']}.{host}"
        t = 5 + start + c_i * 3
        ch = bytes.fromhex(mac.replace(":", ""))
        xid = vlan * 0x100 + c_i
        add(vlan, Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255")
            / UDP(sport=68, dport=67) / BOOTP(op=1, chaddr=ch, xid=xid)
            / DHCP(options=[("message-type", "request"), ("requested_addr", ip), ("hostname", name),
                            ("param_req_list", [1, 3, 6, 15, 51]), "end"]), t)
        add(vlan, Ether(src=ROUTER_MAC, dst=mac) / IP(src=gw, dst=ip) / UDP(sport=67, dport=68)
            / BOOTP(op=2, yiaddr=ip, siaddr=gw, chaddr=ch, xid=xid)
            / DHCP(options=[("message-type", "ack"), ("server_id", gw), ("router", gw),
                            ("name_server", SERVERS["dns"][1]), ("domain", cfg["domain"]),
                            ("lease_time", cfg["lease"]), ("subnet_mask", "255.255.255.0"), "end"]), t + 0.01)
        add(vlan, Ether(src=mac, dst=ROUTER_MAC) / ARP(op=2, hwsrc=mac, psrc=ip, hwdst=ROUTER_MAC, pdst=gw), t + 0.02)

        is_phone = "iPhone" in name or "Galaxy" in name
        is_laptop = "LAPTOP" in name or "MacBook" in name
        if is_phone:
            # mDNS, to the multicast group.
            add(vlan, Ether(src=mac, dst="01:00:5e:00:00:fb") / IP(src=ip, dst="224.0.0.251")
                / UDP(sport=5353, dport=5353) / DNS(qd=DNSQR(qname="_companion-link._tcp.local", qtype="PTR")), t + 1)
        if vlan == 10 or vlan == 20:
            # Browse: look a name up, then HTTPS to the answer. Every few minutes, a different site.
            span = ENDS.get(name, 1800) - t
            for k in range(6):
                name_q, addr = SITES[(c_i * 3 + k + vlan) % len(SITES)]
                tt = t + 20 + k * span / 7
                qid = (xid + k) & 0xFFFF
                dns_mac, dns_ip = SERVERS["dns"]
                # The query is routed to the server VLAN; seen here on the client's.
                qport = next(ports)  # the answer comes back to the port the query left from
                add(vlan, Ether(src=mac, dst=ROUTER_MAC) / IP(src=ip, dst=dns_ip) / UDP(sport=qport, dport=53)
                    / DNS(id=qid, rd=1, qd=DNSQR(qname=name_q)), tt)
                add(vlan, Ether(src=ROUTER_MAC, dst=mac) / IP(src=dns_ip, dst=ip) / UDP(sport=53, dport=qport)
                    / DNS(id=qid, qr=1, aa=0, rd=1, ra=1, qd=DNSQR(qname=name_q),
                          an=DNSRR(rrname=name_q, type="A", ttl=300, rdata=addr)), tt + 0.01)
                tcp_flow(vlan, mac, ip, ROUTER_MAC, addr, 443, tt + 0.05)
        if is_laptop:
            # Office work across VLANs: the file server, the domain controller, a print job.
            for k in range(4):
                tt = t + 40 + k * 400
                if tt > ENDS.get(name, 1800):
                    break
                tcp_flow(vlan, mac, ip, ROUTER_MAC, SERVERS["files"][1], 445, tt)
                tcp_flow(vlan, mac, ip, ROUTER_MAC, SERVERS["dc"][1], 88, tt + 2, n=1)
            tcp_flow(vlan, mac, ip, ROUTER_MAC, "10.20.30.31" if c_i % 2 == 0 else "10.20.30.32", 631, t + 300)
        if name.startswith("CAM-"):
            # Cameras record to the NAS, from minute 5 on.
            for k in range(8):
                tcp_flow(vlan, mac, ip, VLANS[30]["clients"][4][0], "10.20.30.50", 554, t + k * 180, n=4)


def dhcp(vlan, mac, ip, name, xid, t, op="request"):
    """A client asking from 0.0.0.0; answered with an ACK when `ip` is given."""
    cfg = VLANS[vlan]
    gw = f"{cfg['net']}.1"
    ch = bytes.fromhex(mac.replace(":", ""))
    opts = [("message-type", op), ("hostname", name), "end"]
    if ip:
        opts.insert(1, ("requested_addr", ip))
    add(vlan, Ether(src=mac, dst="ff:ff:ff:ff:ff:ff") / IP(src="0.0.0.0", dst="255.255.255.255")
        / UDP(sport=68, dport=67) / BOOTP(op=1, chaddr=ch, xid=xid) / DHCP(options=opts), t)
    if ip:
        add(vlan, Ether(src=ROUTER_MAC, dst=mac) / IP(src=gw, dst=ip) / UDP(sport=67, dport=68)
            / BOOTP(op=2, yiaddr=ip, siaddr=gw, chaddr=ch, xid=xid)
            / DHCP(options=[("message-type", "ack"), ("server_id", gw), ("router", gw),
                            ("name_server", SERVERS["dns"][1]), ("domain", cfg["domain"]),
                            ("lease_time", cfg["lease"]), ("subnet_mask", "255.255.255.0"), "end"]), t + 0.01)
        add(vlan, Ether(src=mac, dst=ROUTER_MAC) / ARP(op=2, hwsrc=mac, psrc=ip, hwdst=ROUTER_MAC, pdst=gw), t + 0.02)


if SHOWCASE:
    # Galaxy-A55 hands its address back.
    a55_mac = VLANS[20]["clients"][0][0]
    add(20, Ether(src=a55_mac, dst=ROUTER_MAC) / IP(src="10.20.20.51", dst="10.20.20.1") / UDP(sport=68, dport=67)
        / BOOTP(op=1, ciaddr="10.20.20.51", chaddr=bytes.fromhex(a55_mac.replace(":", "")), xid=0x14F0)
        / DHCP(options=[("message-type", "release"), ("server_id", "10.20.20.1"), "end"]), 870)

    # LAPTOP-CHLOE renews onto a new address and carries on there.
    chloe_mac = VLANS[10]["clients"][2][0]
    dhcp(10, chloe_mac, "10.20.10.33", "LAPTOP-CHLOE", 0xA10, 1100)
    for k in range(4):
        tt = 1110 + k * 160
        name_q, addr = SITES[(k + 2) % len(SITES)]
        tcp_flow(10, chloe_mac, "10.20.10.33", ROUTER_MAC, addr, 443, tt)
        tcp_flow(10, chloe_mac, "10.20.10.33", ROUTER_MAC, SERVERS["files"][1], 445, tt + 5)

    # A Raspberry Pi plugged into the devices VLAN: it asks, and nothing answers.
    for k in range(6):
        dhcp(30, "b8:27:eb:5e:00:01", None, "raspberrypi", 0xB800 + k, 400 + k * 200, op="discover")

    # The visitor's phone, ten minutes after joining: a telnet login to the entrance camera with
    # the default password, in clear text.
    phone_mac, phone_ip = "a4:83:e7:b0:00:02", "10.20.20.51"
    sport = next(ports)
    t = 1500
    cam = "10.20.30.41"
    add(20, Ether(src=phone_mac, dst=ROUTER_MAC) / IP(src=phone_ip, dst=cam) / TCP(sport=sport, dport=23, flags="S"), t)
    add(20, Ether(src=ROUTER_MAC, dst=phone_mac) / IP(src=cam, dst=phone_ip) / TCP(sport=23, dport=sport, flags="SA"), t + 0.02)
    for k, (c, srv) in enumerate([(b"", b"login: "), (b"admin\r\n", b"Password: "), (b"12345\r\n", b"# ")]):
        if c:
            add(20, Ether(src=phone_mac, dst=ROUTER_MAC) / IP(src=phone_ip, dst=cam)
                / TCP(sport=sport, dport=23, flags="PA") / c, t + 0.5 + k)
        add(20, Ether(src=ROUTER_MAC, dst=phone_mac) / IP(src=cam, dst=phone_ip)
            / TCP(sport=23, dport=sport, flags="PA") / srv, t + 0.6 + k)


def session(vlan, cmac, cip, smac, sip, sport, t, lines):
    """A TCP session with real sequence numbers, so tshark can read what it carries: the handshake,
    then each (from_client, bytes) as one segment, acknowledged."""
    cport = next(ports)
    c_seq, s_seq = 1000, 5000
    clock = [t]

    def put(p):
        add(vlan, p, clock[0])
        clock[0] += 0.02

    put(Ether(src=cmac, dst=smac) / IP(src=cip, dst=sip) / TCP(sport=cport, dport=sport, flags="S", seq=c_seq))
    put(Ether(src=smac, dst=cmac) / IP(src=sip, dst=cip) / TCP(sport=sport, dport=cport, flags="SA", seq=s_seq, ack=c_seq + 1))
    c_seq += 1
    s_seq += 1
    put(Ether(src=cmac, dst=smac) / IP(src=cip, dst=sip) / TCP(sport=cport, dport=sport, flags="A", seq=c_seq, ack=s_seq))
    for from_client, data in lines:
        if isinstance(data, str):
            data = data.encode("latin-1")
        if from_client:
            put(Ether(src=cmac, dst=smac) / IP(src=cip, dst=sip) / TCP(sport=cport, dport=sport, flags="PA", seq=c_seq, ack=s_seq) / data)
            c_seq += len(data)
            put(Ether(src=smac, dst=cmac) / IP(src=sip, dst=cip) / TCP(sport=sport, dport=cport, flags="A", seq=s_seq, ack=c_seq))
        else:
            put(Ether(src=smac, dst=cmac) / IP(src=sip, dst=cip) / TCP(sport=sport, dport=cport, flags="PA", seq=s_seq, ack=c_seq) / data)
            s_seq += len(data)
            put(Ether(src=cmac, dst=smac) / IP(src=cip, dst=sip) / TCP(sport=cport, dport=sport, flags="A", seq=c_seq, ack=s_seq))


def b64(text):
    return base64.b64encode(text.encode()).decode()


def http_response(status, ctype, body):
    return (f"HTTP/1.1 {status}\r\nServer: nginx\r\nContent-Type: {ctype}\r\n"
            f"Content-Length: {len(body)}\r\n\r\n").encode() + body


def certificate(cn, sans, issuer_cn, issuer_org, not_before, not_after, key_seed, ca_seed=None):
    """A DER certificate: signed by a made-up CA, or by itself when ca_seed is None."""
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519
    from cryptography.x509.oid import NameOID

    def name(common, org=None):
        attrs = [x509.NameAttribute(NameOID.COMMON_NAME, common)]
        if org:
            attrs.insert(0, x509.NameAttribute(NameOID.ORGANIZATION_NAME, org))
        return x509.Name(attrs)

    # Ed25519 keys from fixed seeds: its signatures are deterministic, so the same certificate (and
    # fingerprint) comes out each time the capture is regenerated.
    def seeded(seed):
        return ed25519.Ed25519PrivateKey.from_private_bytes(seed.to_bytes(32, "big"))

    key = seeded(key_seed)
    signer = seeded(ca_seed) if ca_seed is not None else key
    cert = (x509.CertificateBuilder()
            .subject_name(name(cn)).issuer_name(name(issuer_cn, issuer_org) if ca_seed is not None else name(cn))
            .public_key(key.public_key()).serial_number(key_seed)
            .not_valid_before(not_before).not_valid_after(not_after)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName(n) for n in sans]), critical=False)
            .sign(signer, None))
    return cert.public_bytes(serialization.Encoding.DER)


def tls_handshake(vlan, cmac, cip, smac, sip, t, server_name, cert_der):
    """A TLS 1.2 handshake: the ClientHello names the server; the server sends its certificate."""
    from scapy.all import raw
    from scapy.layers.tls.all import (TLS, TLSCertificate, TLSClientHello, TLSServerHello,
                                      TLSServerHelloDone, TLS_Ext_ServerName, ServerName)
    from scapy.layers.tls.cert import Cert
    # Fixed randoms, so the capture comes out byte for byte the same each time.
    rand = dict(gmt_unix_time=int(T0), random_bytes=bytes(28))
    hello = raw(TLS(msg=[TLSClientHello(version=0x0303, ciphers=[0xC02B, 0xC02F], **rand,
                                        ext=[TLS_Ext_ServerName(servernames=[ServerName(servername=server_name.encode())])])]))
    answer = raw(TLS(msg=[TLSServerHello(version=0x0303, cipher=0xC02B, **rand), TLSCertificate(certs=[Cert(cert_der)]),
                          TLSServerHelloDone()]))
    session(vlan, cmac, cip, smac, sip, 443, t, [(True, hello), (False, answer)])


if SHOWCASE:
    anna = VLANS[10]["clients"][0]
    ben = VLANS[10]["clients"][1]
    david = VLANS[10]["clients"][3]
    printer2, printer3 = VLANS[30]["clients"][0], VLANS[30]["clients"][1]
    nas_mac, nas_ip = VLANS[30]["clients"][4][0], "10.20.30.50"
    cdn = dict(SITES)["cdn.example.co.uk"]

    def ip_of(vlan, client):
        return f"{VLANS[vlan]['net']}.{client[1]}"

    # TLS 1.2 to sites the office browses: each certificate from the same made-up CA.
    issued, expires = datetime(2026, 6, 1), datetime(2027, 6, 1)
    for k, (site, sans) in enumerate([("www.bbc.co.uk", ["www.bbc.co.uk", "bbc.co.uk"]),
                                      ("github.com", ["github.com", "www.github.com"]),
                                      ("outlook.office365.com", ["outlook.office365.com", "*.office365.com"]),
                                      ("www.google.com", ["www.google.com"])]):
        der = certificate(site, sans, "Sample Web CA", "TracePcap Samples", issued, expires, 3001 + k, ca_seed=3000)
        client = (anna, ben, david, anna)[k]
        tls_handshake(10, client[0], ip_of(10, client), ROUTER_MAC, dict(SITES)[site], 60 + 140 + k * 211, site, der)

    # The NAS's web page, over HTTPS with the certificate it made for itself, expired last year.
    nas_cert = certificate("nas-office.devices.office.example", ["nas-office.devices.office.example", "NAS-OFFICE"],
                           None, None, datetime(2023, 3, 1), datetime(2025, 3, 1), 3100)
    tls_handshake(10, anna[0], ip_of(10, anna), ROUTER_MAC, nas_ip, 640, "nas-office.devices.office.example", nas_cert)

    # Plain-HTTP downloads from the CDN.
    driver = io.BytesIO()
    with zipfile.ZipFile(driver, "w") as z:
        # A fixed date on the entry: zipfile would stamp the current time, changing the capture.
        z.writestr(zipfile.ZipInfo("README.txt", date_time=(2026, 6, 1, 0, 0, 0)),
                   "HP LaserJet M404 driver (sample file, not a real driver)\n")
    session(10, anna[0], ip_of(10, anna), ROUTER_MAC, cdn, 80, 420, [
        (True, "GET /drivers/hp-laserjet-m404.zip HTTP/1.1\r\nHost: cdn.example.co.uk\r\n"
               "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko)"
               " Chrome/131.0 Safari/537.36\r\nAccept: */*\r\n\r\n"),
        (False, http_response("200 OK", "application/zip", driver.getvalue())),
    ])
    session(30, printer2[0], ip_of(30, printer2), ROUTER_MAC, cdn, 80, 480, [
        (True, "GET /firmware/check?model=M404dn&version=20240211 HTTP/1.1\r\nHost: cdn.example.co.uk\r\n"
               "User-Agent: HP-FirmwareUpdate/2.4\r\n\r\n"),
        (False, http_response("200 OK", "application/json", b'{"latest":"20250930","update":true}')),
    ])
    session(10, david[0], ip_of(10, david), ROUTER_MAC, cdn, 80, 905, [
        (True, "GET /api/v1/status HTTP/1.1\r\nHost: cdn.example.co.uk\r\nUser-Agent: curl/8.4.0\r\n\r\n"),
        (False, http_response("404 Not Found", "text/plain", b"not found")),
    ])

    # Logins in the clear. LAPTOP-BEN logs in to the file server over FTP.
    session(10, ben[0], ip_of(10, ben), ROUTER_MAC, SERVERS["files"][1], 21, 700, [
        (False, "220 files.office.example FTP ready\r\n"), (True, "USER ben\r\n"),
        (False, "331 Password required for ben\r\n"), (True, "PASS Summer2026!\r\n"),
        (False, "230 User ben logged in\r\n"), (True, "QUIT\r\n"), (False, "221 Goodbye\r\n"),
    ])
    # The NAS's web page: the default password first, refused, then Anna's account.
    for k, (creds, answer) in enumerate([("admin:admin", "401 Unauthorized"), ("anna:Nas-Office-7", "200 OK")]):
        session(10, anna[0], ip_of(10, anna), ROUTER_MAC, nas_ip, 80, 650 + k * 4, [
            (True, f"GET /admin/ HTTP/1.1\r\nHost: nas-office.devices.office.example\r\n"
                   f"Authorization: Basic {b64(creds)}\r\nUser-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n\r\n"),
            (False, http_response(answer, "text/html", b"<html><body>NAS-OFFICE</body></html>")),
        ])
    # A printer's scan-to-email through the office's mail relay: SMTP AUTH LOGIN, then the email
    # with the scan attached.
    scan = b"%PDF-1.4\n% sample scan, not a real document\n1 0 obj << /Type /Catalog >> endobj\n%%EOF\n"
    email = ("From: scanner@office.example\r\nTo: anna@office.example\r\nSubject: Scan from HP-LaserJet-3F\r\n"
             "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b1\"\r\n\r\n"
             "--b1\r\nContent-Type: text/plain\r\n\r\nScanned document attached.\r\n"
             "--b1\r\nContent-Type: application/pdf; name=\"scan-0001.pdf\"\r\n"
             "Content-Disposition: attachment; filename=\"scan-0001.pdf\"\r\nContent-Transfer-Encoding: base64\r\n\r\n"
             + base64.b64encode(scan).decode() + "\r\n--b1--\r\n.\r\n")
    session(30, printer3[0], ip_of(30, printer3), ROUTER_MAC, SERVERS["mail"][1], 25, 1240, [
        (False, "220 mail.office.example ESMTP\r\n"), (True, "EHLO HP-LaserJet-3F\r\n"),
        (False, "250-mail.office.example\r\n250 AUTH LOGIN PLAIN\r\n"), (True, "AUTH LOGIN\r\n"),
        (False, "334 VXNlcm5hbWU6\r\n"), (True, b64("scanner@office.example") + "\r\n"),
        (False, "334 UGFzc3dvcmQ6\r\n"), (True, b64("Scan2Mail!") + "\r\n"),
        (False, "235 2.7.0 Authentication successful\r\n"),
        (True, "MAIL FROM:<scanner@office.example>\r\n"), (False, "250 OK\r\n"),
        (True, "RCPT TO:<anna@office.example>\r\n"), (False, "250 OK\r\n"),
        (True, "DATA\r\n"), (False, "354 Go ahead\r\n"), (True, email), (False, "250 Queued\r\n"),
        (True, "QUIT\r\n"), (False, "221 Bye\r\n"),
    ])

    # A mistyped name the DNS server can't resolve.
    dns_mac, dns_ip = SERVERS["dns"]
    for k in range(2):
        qport = next(ports)
        add(10, Ether(src=david[0], dst=ROUTER_MAC) / IP(src=ip_of(10, david), dst=dns_ip) / UDP(sport=qport, dport=53)
            / DNS(id=0x7A00 + k, rd=1, qd=DNSQR(qname="outlok.office365.com")), 860 + k)
        add(10, Ether(src=ROUTER_MAC, dst=david[0]) / IP(src=dns_ip, dst=ip_of(10, david)) / UDP(sport=53, dport=qport)
            / DNS(id=0x7A00 + k, qr=1, rd=1, ra=1, rcode=3, qd=DNSQR(qname="outlok.office365.com")), 860.01 + k)

pkts.sort(key=lambda p: float(p.time))
out = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                   "office_showcase.pcap" if SHOWCASE else "small_office.pcap")
wrpcap(out, pkts)
print(f"Wrote {out}: {len(pkts)} packets")
