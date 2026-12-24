# Generates snmp-communities.pcap (#1462): SNMP v1/v2c communities and a system-group answer.
#  - NMS 10.0.0.9 gets the system group from switch 10.0.0.254 with "public" (v2c); the switch
#    answers with sysDescr, sysObjectID (Cisco, enterprise 9), sysUpTime and sysName together.
#  - NMS sets sysLocation on the switch with "private" (v2c); the switch answers.
#  - NMS asks printer 10.0.0.60 with "s3cr3t" (v1); the printer never answers.
#  - The switch sends the NMS a v2c trap with community "traps".
# Run: python3 snmp-communities.gen.py snmp-communities.pcap
import sys
from scapy.all import Ether, IP, UDP, wrpcap
from scapy.asn1.asn1 import ASN1_OID, ASN1_STRING, ASN1_TIME_TICKS
from scapy.layers.snmp import SNMP, SNMPget, SNMPresponse, SNMPset, SNMPtrapv2, SNMPvarbind

NMS, SW, PRN = '10.0.0.9', '10.0.0.254', '10.0.0.60'
T0 = 1730000000.0
pkts = []

def add(p, dt):
    p.time = T0 + dt
    pkts.append(p)

SYS = ['1.3.6.1.2.1.1.1.0', '1.3.6.1.2.1.1.2.0', '1.3.6.1.2.1.1.3.0', '1.3.6.1.2.1.1.5.0']
add(Ether() / IP(src=NMS, dst=SW) / UDP(sport=50161, dport=161) / SNMP(version=1, community='public',
    PDU=SNMPget(id=7, varbindlist=[SNMPvarbind(oid=ASN1_OID(o)) for o in SYS])), 0)
add(Ether() / IP(src=SW, dst=NMS) / UDP(sport=161, dport=50161) / SNMP(version=1, community='public', PDU=SNMPresponse(id=7, varbindlist=[
    SNMPvarbind(oid=ASN1_OID(SYS[0]), value=ASN1_STRING('Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M), Version 15.0(2)SE11')),
    SNMPvarbind(oid=ASN1_OID(SYS[1]), value=ASN1_OID('1.3.6.1.4.1.9.1.1208')),
    SNMPvarbind(oid=ASN1_OID(SYS[2]), value=ASN1_TIME_TICKS(123456)),
    SNMPvarbind(oid=ASN1_OID(SYS[3]), value=ASN1_STRING('core-sw-1'))])), 1)
add(Ether() / IP(src=NMS, dst=SW) / UDP(sport=50162, dport=161) / SNMP(version=1, community='private', PDU=SNMPset(id=8, varbindlist=[
    SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.6.0'), value=ASN1_STRING('Moved to rack 4'))])), 2)
add(Ether() / IP(src=SW, dst=NMS) / UDP(sport=161, dport=50162) / SNMP(version=1, community='private', PDU=SNMPresponse(id=8, varbindlist=[
    SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.6.0'), value=ASN1_STRING('Moved to rack 4'))])), 3)
add(Ether() / IP(src=NMS, dst=PRN) / UDP(sport=50163, dport=161) / SNMP(version=0, community='s3cr3t',
    PDU=SNMPget(id=9, varbindlist=[SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.1.0'))])), 4)
add(Ether() / IP(src=SW, dst=NMS) / UDP(sport=50999, dport=162) / SNMP(version=1, community='traps', PDU=SNMPtrapv2(id=10, varbindlist=[
    SNMPvarbind(oid=ASN1_OID('1.3.6.1.2.1.1.3.0'), value=ASN1_TIME_TICKS(123460))])), 5)

wrpcap(sys.argv[1] if len(sys.argv) > 1 else 'snmp-communities.pcap', pkts)
