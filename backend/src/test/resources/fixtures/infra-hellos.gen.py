# Generates infra-hellos.pcap (#1463): a DHCPv6 Request naming its client (option 39) and the address
# it asks for, an OSPF Hello from a router and an EIGRP Hello from another.
# Run: python3 infra-hellos.gen.py infra-hellos.pcap
import sys
from scapy.all import IP, IPv6, UDP, Ether, wrpcap, load_contrib
from scapy.layers.dhcp6 import DHCP6_Request, DHCP6OptClientFQDN, DHCP6OptIA_NA, DHCP6OptIAAddress, DHCP6OptClientId, DUID_LL
load_contrib('ospf')
load_contrib('eigrp')
from scapy.contrib.ospf import OSPF_Hdr, OSPF_Hello
from scapy.contrib.eigrp import EIGRP

T0 = 1730000000.0
pkts = []

def add(p, dt):
    p.time = T0 + dt
    pkts.append(p)

# DHCPv6 Request from the client's link-local address, naming itself and the address it takes.
add(Ether() / IPv6(src='fe80::a1b2:c3ff:fed4:e5f6', dst='ff02::1:2') / UDP(sport=546, dport=547)
    / DHCP6_Request(trid=0x1234) / DHCP6OptClientId(duid=DUID_LL(lladdr='a1:b2:c3:d4:e5:f6'))
    / DHCP6OptClientFQDN(flags=1, fqdn='laptop-six.corp.example')
    / DHCP6OptIA_NA(iaid=1, ianaopts=[DHCP6OptIAAddress(addr='2001:db8:10::42')]), 0)

# An OSPF Hello from router 10.0.0.1, router ID 1.1.1.1, area 0.
add(Ether() / IP(src='10.0.0.1', dst='224.0.0.5', ttl=1) / OSPF_Hdr(src='1.1.1.1', area='0.0.0.0')
    / OSPF_Hello(router='10.0.0.1', backup='0.0.0.0'), 1)

# An EIGRP Hello (opcode 5) from router 10.0.0.3, AS 100.
add(Ether() / IP(src='10.0.0.3', dst='224.0.0.10', ttl=2) / EIGRP(opcode=5, asn=100), 2)

wrpcap(sys.argv[1], pkts)
