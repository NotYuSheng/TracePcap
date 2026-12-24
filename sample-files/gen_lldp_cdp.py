#!/usr/bin/env python3
"""Generate lldp_cdp.pcap: network devices naming themselves over LLDP and CDP (#1459).

Switches, access points and phones announce themselves every 30-60 s on their own link. A capture
taken on a SPAN port or a trunk sees them: name, model and software, the port they announce from,
a management address, the native VLAN and what the device is (bridge, router, AP, phone).

The devices, each of which also sends a little IP traffic so it is a host on the map:

- core-sw1      CDP. Cisco Catalyst 9300, IOS XE, management address 10.20.0.2; switch + router.
- ap-lobby      LLDP. Aruba AP-515, management address 10.20.0.31; bridge + WLAN access point.
- SEP00112233AABB  LLDP-MED and CDP. A Cisco IP phone, 10.20.50.20; telephone (and bridge).
- edge-sw7      LLDP with no management address: found by the MAC its IP traffic comes from.
- files01       LLDP from lldpd on a Linux server; station only, so it votes nothing.

The capture runs ten minutes, with each device announcing every 30 s.
"""
import os
import socket
import sys

from scapy.all import IP, UDP, TCP, Ether, wrpcap, LLC, SNAP, Raw
from scapy.contrib.cdp import (
    CDPv2_HDR,
    CDPMsgDeviceID,
    CDPMsgSoftwareVersion,
    CDPMsgPlatform,
    CDPMsgAddr,
    CDPAddrRecordIPv4,
    CDPMsgPortID,
    CDPMsgCapabilities,
    CDPMsgNativeVLAN,
)
from scapy.contrib.lldp import (
    LLDPDUChassisID,
    LLDPDUPortID,
    LLDPDUTimeToLive,
    LLDPDUSystemName,
    LLDPDUSystemDescription,
    LLDPDUSystemCapabilities,
    LLDPDUManagementAddress,
    LLDPDUPortDescription,
    LLDPDUEndOfLLDPDU,
)

START = 1_764_000_000.0  # fixed, so the file is byte-for-byte reproducible
LLDP_DST = "01:80:c2:00:00:0e"
CDP_DST = "01:00:0c:cc:cc:cc"
NMS = ("10.20.40.10", "02:00:00:00:40:10")

# CDP capability bits
CDP_ROUTER, CDP_SWITCH, CDP_IGMP, CDP_PHONE = 0x01, 0x08, 0x20, 0x80


def lldp(mac, name, desc, port, caps, mgmt_ip=None, port_desc=None):
    pdu = (
        LLDPDUChassisID(subtype=4, id=mac)
        / LLDPDUPortID(subtype=5, id=port)
        / LLDPDUTimeToLive(ttl=120)
    )
    if port_desc:
        pdu = pdu / LLDPDUPortDescription(description=port_desc)
    pdu = pdu / LLDPDUSystemName(system_name=name) / LLDPDUSystemDescription(description=desc)
    cap_fields = {}
    for c in caps:
        cap_fields[c + "_available"] = 1
        cap_fields[c + "_enabled"] = 1
    pdu = pdu / LLDPDUSystemCapabilities(**cap_fields)
    if mgmt_ip:
        pdu = pdu / LLDPDUManagementAddress(
            management_address_subtype=1,
            management_address=socket.inet_aton(mgmt_ip),
            interface_numbering_subtype=2,
            interface_number=1,
        )
    return Ether(src=mac, dst=LLDP_DST, type=0x88CC) / pdu / LLDPDUEndOfLLDPDU()


def cdp(mac, device_id, platform, software, port, cap, ip, native_vlan=None):
    msgs = [
        CDPMsgDeviceID(val=device_id),
        CDPMsgSoftwareVersion(val=software),
        CDPMsgPlatform(val=platform),
        CDPMsgAddr(naddr=1, addr=[CDPAddrRecordIPv4(addr=ip)]),
        CDPMsgPortID(iface=port),
        CDPMsgCapabilities(cap=cap),
    ]
    if native_vlan is not None:
        msgs.append(CDPMsgNativeVLAN(vlan=native_vlan))
    hdr = CDPv2_HDR(vers=2, ttl=180, msg=msgs)
    return Ether(src=mac, dst=CDP_DST) / LLC(dsap=0xAA, ssap=0xAA, ctrl=3) / SNAP(OUI=0x0C, code=0x2000) / hdr


def udp(src, dst, sport, dport, payload=b"x" * 40):
    (sip, smac), (dip, dmac) = src, dst
    return Ether(src=smac, dst=dmac) / IP(src=sip, dst=dip, ttl=255) / UDP(sport=sport, dport=dport) / Raw(payload)


SWITCH = ("10.20.0.2", "00:1b:54:aa:00:02")  # Cisco OUI
AP = ("10.20.0.31", "20:4c:03:aa:00:31")  # Aruba OUI
PHONE = ("10.20.50.20", "00:11:22:33:aa:bb")
CALL_MANAGER = ("10.20.40.20", "02:00:00:00:40:20")
EDGE = ("10.20.0.7", "00:1b:54:aa:00:07")
SERVER = ("10.20.40.30", "02:00:00:00:40:30")


def main(out):
    pkts = []
    for i in range(20):  # ten minutes, every 30 s
        t = START + i * 30
        frames = [
            cdp(SWITCH[1], "core-sw1.office.example", "cisco C9300-24P",
                "Cisco IOS XE Software, Version 17.09.04a", "GigabitEthernet1/0/24",
                CDP_ROUTER | CDP_SWITCH | CDP_IGMP, SWITCH[0], native_vlan=10),
            lldp(AP[1], "ap-lobby", "ArubaOS (MODEL: 515), Version 8.10.0.6",
                 AP[1], ["mac_bridge", "wlan_access_point"], AP[0], port_desc="bond0"),
            lldp(PHONE[1], "SEP00112233AABB", "Cisco IP Phone 8845, sip88xx.14-2-1",
                 "Port 1", ["mac_bridge", "telephone"], PHONE[0]),
            cdp(PHONE[1], "SEP00112233AABB", "Cisco IP Phone 8845", "sip88xx.14-2-1",
                "Port 1", CDP_SWITCH | CDP_PHONE, PHONE[0]),
            lldp(EDGE[1], "edge-sw7", "Cisco IOS Software, C2960X", "Gi1/0/48",
                 ["mac_bridge"], None, port_desc="uplink to core"),
            lldp(SERVER[1], "files01", "Debian GNU/Linux 12 (bookworm) Linux 6.1.0",
                 SERVER[1], ["station_only"], SERVER[0], port_desc="eth0"),
        ]
        # A little IP traffic so each device is a host: SNMP traps and syslog to the NMS, CAPWAP
        # from the AP, SIP from the phone, file traffic to the server.
        frames += [
            udp(SWITCH, NMS, 514, 514),
            udp(AP, NMS, 5246, 5246),
            udp(PHONE, CALL_MANAGER, 5060, 5060),
            udp(EDGE, NMS, 161, 162),
            Ether(src=NMS[1], dst=SERVER[1]) / IP(src=NMS[0], dst=SERVER[0]) / TCP(sport=40000 + i, dport=445, flags="S"),
        ]
        for j, f in enumerate(frames):
            f.time = t + j * 0.05
            pkts.append(f)
    wrpcap(out, pkts)
    print(f"wrote {out}: {len(pkts)} packets")


if __name__ == "__main__":
    here = os.path.dirname(os.path.abspath(__file__))
    main(sys.argv[1] if len(sys.argv) > 1 else os.path.join(here, "lldp_cdp.pcap"))
