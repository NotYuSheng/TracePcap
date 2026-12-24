# Generates service-announcements.pcap (#1458, #343, #1460): devices announcing what they are over
# mDNS / DNS-SD, SSDP and WS-Discovery, plus a client's mDNS query and SSDP M-SEARCH (not
# announcements). Run: python3 service-announcements.gen.py service-announcements.pcap
import sys
from scapy.all import IP, UDP, Ether, Raw, wrpcap
from scapy.layers.dns import DNS, DNSRR, DNSQR, DNSRRSRV

T0 = 1730000000.0
pkts = []

def add(p, dt):
    p.time = T0 + dt
    pkts.append(p)

def txt(*kv):
    return [s.encode() for s in kv]

# mDNS response from a Chromecast (10.0.0.40): PTR, SRV and TXT for _googlecast._tcp.
cast = DNS(qr=1, aa=1, qd=None, an=[
    DNSRR(rrname='_googlecast._tcp.local', type='PTR', ttl=120, rdata='Living-Room-TV._googlecast._tcp.local'),
    DNSRRSRV(rrname='Living-Room-TV._googlecast._tcp.local', ttl=120, priority=0, weight=0, port=8009, target='chromecast-1.local'),
    DNSRR(rrname='Living-Room-TV._googlecast._tcp.local', type='TXT', ttl=120,
          rdata=txt('id=abc123', 'md=Chromecast Ultra', 'fn=Living Room TV', 've=05'))])
add(Ether() / IP(src='10.0.0.40', dst='224.0.0.251') / UDP(sport=5353, dport=5353) / cast, 0)

# mDNS response from a printer (10.0.0.50): _ipp._tcp with ty=.
printer = DNS(qr=1, aa=1, qd=None, an=[
    DNSRR(rrname='_ipp._tcp.local', type='PTR', ttl=120, rdata='Office Printer._ipp._tcp.local'),
    DNSRR(rrname='Office Printer._ipp._tcp.local', type='TXT', ttl=120,
          rdata=txt('ty=HP LaserJet 400 M401dne', 'product=(HP LaserJet 400)', 'pdl=application/pdf'))])
add(Ether() / IP(src='10.0.0.50', dst='224.0.0.251') / UDP(sport=5353, dport=5353) / printer, 1)

# A laptop's mDNS query (10.0.0.10): asks, announces nothing.
q = DNS(qr=0, qd=DNSQR(qname='_googlecast._tcp.local', qtype='PTR'))
add(Ether() / IP(src='10.0.0.10', dst='224.0.0.251') / UDP(sport=5353, dport=5353) / q, 2)

# SSDP NOTIFY from a media renderer (10.0.0.60).
notify = ('NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nCACHE-CONTROL: max-age=1800\r\n'
          'LOCATION: http://10.0.0.60:49152/description.xml\r\n'
          'NT: urn:schemas-upnp-org:device:MediaRenderer:1\r\nNTS: ssdp:alive\r\n'
          'SERVER: Linux/4.9 UPnP/1.0 Samsung-TV/1.0\r\n'
          'USN: uuid:12345678-aaaa-bbbb-cccc-0123456789ab::urn:schemas-upnp-org:device:MediaRenderer:1\r\n\r\n')
add(Ether() / IP(src='10.0.0.60', dst='239.255.255.250') / UDP(sport=1900, dport=1900) / Raw(notify.encode()), 3)

# A client's SSDP M-SEARCH (10.0.0.10): a search, not an announcement.
msearch = ('M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\nMX: 2\r\n'
           'ST: ssdp:all\r\n\r\n')
add(Ether() / IP(src='10.0.0.10', dst='239.255.255.250') / UDP(sport=51000, dport=1900) / Raw(msearch.encode()), 4)

# WS-Discovery Hello from an ONVIF camera (10.0.0.70).
hello = ('<?xml version="1.0" encoding="UTF-8"?>'
         '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
         'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
         'xmlns:d="http://schemas.xmlsoap.org/ws/2005/04/discovery" '
         'xmlns:dn="http://www.onvif.org/ver10/network/wsdl">'
         '<s:Header><a:Action>http://schemas.xmlsoap.org/ws/2005/04/discovery/Hello</a:Action></s:Header>'
         '<s:Body><d:Hello><a:EndpointReference><a:Address>urn:uuid:cam-0001</a:Address></a:EndpointReference>'
         '<d:Types>dn:NetworkVideoTransmitter</d:Types>'
         '<d:Scopes>onvif://www.onvif.org/type/video_encoder onvif://www.onvif.org/hardware/DS-2CD2042WD '
         'onvif://www.onvif.org/name/HIKVISION onvif://www.onvif.org/location/city/lobby</d:Scopes>'
         '<d:XAddrs>http://10.0.0.70/onvif/device_service</d:XAddrs>'
         '<d:MetadataVersion>1</d:MetadataVersion></d:Hello></s:Body></s:Envelope>')
add(Ether() / IP(src='10.0.0.70', dst='239.255.255.250') / UDP(sport=3702, dport=3702) / Raw(hello.encode()), 5)

wrpcap(sys.argv[1], pkts)
