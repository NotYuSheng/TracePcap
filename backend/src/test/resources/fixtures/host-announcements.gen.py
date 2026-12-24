# Generates host-announcements.pcap (#1461, #1462): Windows NetBIOS browser announcements (a
# workstation, a domain controller, a Samba server) and SNMP: a switch answering a get for
# sysDescr / sysName / sysLocation with community "public", and a SetRequest to it.
# Run: python3 host-announcements.gen.py host-announcements.pcap
import sys
from scapy.all import IP, UDP, Ether, wrpcap
from scapy.layers.netbios import NBTDatagram
import struct
from scapy.all import Raw
from scapy.layers.smb import BRWS_HostAnnouncement, BRWS_LocalMasterAnnouncement
from scapy.layers.snmp import SNMP, SNMPresponse, SNMPget, SNMPset, SNMPvarbind, SNMPinform
from scapy.asn1.asn1 import ASN1_OID, ASN1_STRING

T0 = 1730000000.0
pkts = []

def add(p, dt):
    p.time = T0 + dt
    pkts.append(p)

def mailslot(data):
    """An SMB Transaction (mailslot write) to \\MAILSLOT\\BROWSE carrying data, its counts filled in."""
    name = b'\\MAILSLOT\\BROWSE\x00'
    header = b'\xffSMB' + bytes([0x25]) + bytes(4) + bytes([0x00]) + bytes(2) + bytes(2) + bytes(8) + bytes(2) + bytes(8)
    offset = 32 + 1 + 17 * 2 + 2 + len(name)
    words = struct.pack('<HHHHBBHIHHHHHBB', 0, len(data), 0, 0, 0, 0, 0, 0, 0, 0, 0, len(data), offset, 3, 0)
    words += struct.pack('<HHH', 1, 1, 2)
    return header + bytes([17]) + words + struct.pack('<H', len(name) + len(data)) + name + data

def browse(src, cls, name, major, minor, stype, comment, dt):
    ann = cls(ServerName=name, OSVersionMajor=major, OSVersionMinor=minor, ServerType=stype, Comment=comment)
    p = (Ether() / IP(src=src, dst='10.0.0.255') / UDP(sport=138, dport=138)
         / NBTDatagram(SourceIP=src, SourceName=name, DestinationName='WORKGROUP')
         / Raw(mailslot(bytes(ann))))
    add(p, dt)

# A Windows 10 workstation: workstation, server, NT workstation, potential browser.
browse('10.0.0.21', BRWS_HostAnnouncement, 'DESKTOP-ALICE', 10, 0, 0x00011003, 'Alice laptop', 0)
# A domain controller: server, domain controller, NT server, master browser (local master announcement).
browse('10.0.0.2', BRWS_LocalMasterAnnouncement, 'DC01', 10, 0, 0x0004902B, '', 1)
# A Samba server, as Samba really announces: workstation, server, print queue, Unix, NT workstation,
# NT server (so the Windows-server bits are set too).
browse('10.0.0.30', BRWS_HostAnnouncement, 'NAS', 6, 1, 0x00809A03, 'Samba 4.15', 2)

SW, NMS = '10.0.0.254', '10.0.0.5'
desc = 'Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11, RELEASE SOFTWARE (fc3)'
add(Ether() / IP(src=NMS, dst=SW) / UDP(sport=50161, dport=161) / SNMP(community='public', PDU=SNMPget(id=7, varbindlist=[
    SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.1.0')), SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.5.0')),
    SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.6.0'))])), 3)
add(Ether() / IP(src=SW, dst=NMS) / UDP(sport=161, dport=50161) / SNMP(community='public', PDU=SNMPresponse(id=7, varbindlist=[
    SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.1.0'), value=ASN1_STRING(desc)),
    SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.5.0'), value=ASN1_STRING('core-sw-1')),
    SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.6.0'), value=ASN1_STRING('Server room, rack 2'))])), 4)
# Someone writes to it: a SetRequest of sysContact.
add(Ether() / IP(src=NMS, dst=SW) / UDP(sport=50162, dport=161) / SNMP(community='private', PDU=SNMPset(id=8, varbindlist=[
    SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.4.0'), value=ASN1_STRING('evil@example.com'))])), 5)

# A GetRequest to a host that never answers: no entry for it.
add(Ether() / IP(src=NMS, dst='10.0.0.77') / UDP(sport=50163, dport=161) / SNMP(community='public', PDU=SNMPget(id=9, varbindlist=[
    SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.1.0'))])), 6)
# The switch informs the manager (an agent's message, to the manager): the switch's, not the manager's.
add(Ether() / IP(src=SW, dst=NMS) / UDP(sport=161, dport=162) / SNMP(version=1, community='public', PDU=SNMPinform(id=10, varbindlist=[
    SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.3.0'), value=ASN1_STRING('up'))])), 7)

wrpcap(sys.argv[1], pkts)
