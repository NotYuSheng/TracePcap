# Generates spanning-tree.pcap (#1463): spanning-tree BPDUs from two switches.
#  - IEEE RSTP (to 01:80:c2:00:00:00): core switch 00:1a:2b:00:00:01 is the root (priority 4096,
#    extension 0) and says so; access switch 00:1a:2b:00:00:02 names it as root, path cost 4.
#  - Cisco PVST+ (to 01:00:0c:cc:cc:cd, SNAP, with the originating-VLAN TLV): VLAN 10's root is the
#    core switch, VLAN 20's root is the access switch, both BPDUs sent by the access switch.
# Run: python3 spanning-tree.gen.py spanning-tree.pcap
import struct
import sys
from scapy.all import Dot3, LLC, SNAP, Raw, wrpcap
from scapy.layers.l2 import STP

T0 = 1730000000.0
CORE, ACCESS = '00:1a:2b:00:00:01', '00:1a:2b:00:00:02'
pkts = []

def add(p, dt):
    p.time = T0 + dt
    pkts.append(p)

def rstp(src, root_prio, root_mac, cost, bridge_prio, bridge_mac, port):
    return (Dot3(src=src, dst='01:80:c2:00:00:00') / LLC(dsap=0x42, ssap=0x42, ctrl=3)
            / STP(version=2, bpdutype=2, rootid=root_prio, rootmac=root_mac, pathcost=cost,
                  bridgeid=bridge_prio, bridgemac=bridge_mac, portid=port))

def pvst(src, vlan, root_mac, cost, bridge_mac, port):
    # Priority 32768 plus the VLAN in the extended system ID, as Cisco sends it, then the
    # originating-VLAN TLV (type 0, length 2) that PVST+ appends.
    bpdu = STP(version=2, bpdutype=2, rootid=32768 + vlan, rootmac=root_mac, pathcost=cost,
               bridgeid=32768 + vlan, bridgemac=bridge_mac, portid=port)
    return (Dot3(src=src, dst='01:00:0c:cc:cc:cd') / LLC(dsap=0xaa, ssap=0xaa, ctrl=3)
            / SNAP(OUI=0x00000c, code=0x010b) / bpdu / Raw(b'\x00' + struct.pack('>HHH', 0, 2, vlan)))

for i in range(3):
    add(rstp(CORE, 4096, CORE, 0, 4096, CORE, 0x8001), 2 * i)
    add(rstp(ACCESS, 4096, CORE, 4, 32768, ACCESS, 0x8018), 2 * i + 1)
add(pvst(ACCESS, 10, CORE, 4, ACCESS, 0x8018), 10)
add(pvst(ACCESS, 20, ACCESS, 0, ACCESS, 0x8018), 11)

wrpcap(sys.argv[1] if len(sys.argv) > 1 else 'spanning-tree.pcap', pkts)
