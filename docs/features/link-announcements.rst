Network Devices Naming Themselves (LLDP and CDP)
================================================

Switches, routers, Wi-Fi access points and IP phones announce themselves on their
own link every 30 to 60 seconds, over **LLDP** (IEEE 802.1AB, with the LLDP-MED
extension phones use) and Cisco's **CDP**. Each announcement carries:

- the **name** an administrator configured on the device (``core-sw1``);
- its **model and software** (``cisco C9300-24P``, ``Cisco IOS XE … 17.09.04a``);
- the **port** it sent from (``GigabitEthernet1/0/24``) and the port's description;
- a **management address**, and the port's **native VLAN**;
- what it **is**: router, switch, access point, phone, repeater, cable modem, or an
  end host (``station-only``).

TracePcap reads them from every capture: nDPI and tshark run on all of them (see
:doc:`/architecture/decisions/0001-analysis-tools-always-on-or-optional`), and this is
one tshark pass over the LLDP and CDP frames.

.. important::

   These frames are link-local multicast, and switches don't forward them. A capture
   has them only when it was taken on a **SPAN port, a trunk, or the device's own
   link**. A capture from a laptop's Wi-Fi usually has none, which is normal.


What it changes
---------------

**The host's name.** The configured name becomes the host's hostname, shown with an
**LLDP** or **CDP** badge, unless it names no host (an address, a MAC, or free text
with spaces). It ranks with mDNS: below a DHCP hostname, above NetBIOS,
LLMNR and reverse DNS.

**The host's type.** What the device says it is votes for its device type, at **+60**
(the MAC vendor's guess is +40): a router, switch, access point, repeater or cable
modem votes *Router / Gateway*, and a phone votes *IoT* (a phone also bridges the PC
port behind it, which doesn't make it a switch). An end host votes nothing. A Linux
server's bridge and router flags count for little (+20): lldpd sets them for a Docker or
virtual-machine bridge and for IP forwarding. A Linux-based network OS (Cumulus, SONiC)
still counts in full. It is a
vote, not an override: strong contrary evidence can still win, and you can change
the identity from the host's details.

**The host's details.** The host's **Identity** tab has a *What it announced* section
with everything above, how many times it was sent, and when.


Where it goes
-------------

Beside the host's details, what a device announced (its name, platform,
software, switch port, capabilities and native VLAN, and which protocol said so)
goes on the knowledge board with the host, so the story and the checks can use
it, and the capture chat's *Host* tool returns it. It stays marked as the
device's own claim, with how it was tied to the host: a management-address match
is preferred, and a MAC match is labelled as such (see below).

Which host it is
----------------

An announcement belongs to the host at its **management address**. A device that
gives none is matched by **the MAC it sent from**: the host whose traffic came from
that MAC (or the chassis MAC LLDP names), among the addresses inside your network: an
address beyond a router is seen with the router's MAC, and isn't the router. The section says when a match was by MAC,
because a switch often sends from a port's MAC, not the one its own IP traffic uses,
so that match can miss or, rarely, land on the wrong host.

A device that sent no IP traffic in the capture is not a host on the map, so its
announcement is stored but not shown on one.


Trust
-----

The device says all of this about itself, and nothing checks it. Anyone on the link
can send an LLDP or CDP frame naming any device, which is why it votes rather than
decides. A device that suddenly announces a different name, model or software between
captures is worth a look.


Trying it
---------

``sample-files/gen_lldp_cdp.py`` writes ``lldp_cdp.pcap``: a CDP switch, an access
point, a phone sending both protocols, a switch with no management address (matched by
MAC) and a Linux server announcing itself as an end host.

API: ``GET /api/v1/files/{fileId}/hosts/{ip}/link-announcements``.
