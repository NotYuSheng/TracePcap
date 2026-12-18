Service Announcements
=====================

Devices on a local network advertise themselves so others can find them. TracePcap reads
seven protocols and keeps, per host, what each device said it is:

- **mDNS / DNS-SD** (UDP 5353): the services a device offers (``_ipp._tcp`` for a printer,
  ``_googlecast._tcp`` for a Chromecast, ``_hap._tcp`` for HomeKit, ``_airplay._tcp``…)
  and their TXT records, which often name the model (``md=Chromecast Ultra``,
  ``ty=HP LaserJet 400``) and the name it was given (``fn=Living Room TV``).
- **SSDP / UPnP** (UDP 1900): its device type
  (``urn:schemas-upnp-org:device:MediaRenderer:1``), its ``SERVER`` string, the URL of its
  description and its UUID.
- **WS-Discovery** (UDP 3702): its types (``pub:Computer``, a printer's, ONVIF's
  ``NetworkVideoTransmitter`` for a camera) and scopes, where an ONVIF camera names its
  make, model, name and location.

- **NetBIOS browser** (UDP 138): a Windows host's Host or Local Master Announcement,
  with its name, Windows version (``10.0`` is Windows 10, 11 or Server 2016 and later)
  and its roles from the server-type flags: workstation, file or print server, SQL server,
  domain controller, master browser, or Unix (Samba).
- **SNMP v1 / v2c** (UDP 161, 162): an agent's GetResponse or Trap, with its ``sysDescr``
  (often the exact device and firmware: "Cisco IOS Software, C2960 … 15.0(2)SE11"),
  ``sysName`` and ``sysLocation``. v1 and v2c send the community string in clear text:
  that is noted on the agent (only whether it's a default, ``public`` or ``private``, never
  a custom value), and so is any ``SetRequest`` written to it.

- **OSPF and EIGRP hellos**: a router announcing itself to its neighbours, with its OSPF
  router ID and area, or its EIGRP autonomous system. A host sending them is a
  **Router** (or a host running a routing daemon, which is routing too). OSPFv3 and EIGRP
  for IPv6 say hello from a link-local address, which isn't the host anyone sees, so
  those are left out.

DHCPv6's client FQDN (option 39) isn't an announcement but a hostname: the v6
counterpart of DHCP's option 12, recorded as a DHCP hostname on the address the client
asks to take, from its own Solicit, Request, Renew or Rebind only. It sends from its
link-local address, so a message naming no address names no one; a server's Reply, a
relay's forward, a Decline (the address is another host's) or a Release is left out.

Only announcements count: an mDNS response, an SSDP ``NOTIFY`` or reply to a search (from
whatever port the device answers on), a WS-Discovery ``Hello`` or ``ProbeMatches``. A
client's query or search says what it is looking for, not what it is, and is left out. So
is an mDNS response that gives addresses none of which is its sender's: a Bonjour sleep
proxy (an Apple TV, say) or gateway answering for other devices, whose services aren't its
own.

What it is
----------

From the services it advertises, a device is a **Printer**, **Camera**, **Media device**
(TVs, speakers, Chromecast, AirPlay, UPnP media renderers), **Smart home** (HomeKit,
Matter), **Phone or tablet**, **Computer**, **File sharing** (SMB, AFP, NFS, Samba) or
**Router** (a UPnP internet gateway). A NetBIOS host is a **Domain controller**, a
**Server** or a **Computer** by its roles; an SNMP agent a **Network device**, **Printer**
or **UPS** by its description. Its model comes from the TXT keys ``md``, ``model``, ``ty``,
``usb_MDL``, ``am`` or ``product``, or ONVIF's ``hardware`` scope. Its name comes from
``fn`` or ``n``, ONVIF's ``name``, or its mDNS instance name.

Where it shows
--------------

- **Host details → What it advertises**: each protocol's kind, name, model, the services
  it advertised and its raw keys.
- **Device type**: a printer, camera, media device, smart-home device or UPS votes **IoT**,
  a router or network device **Router**, a domain controller or server **Server**, a phone
  or tablet **Mobile**, and a computer **Laptop/Desktop** (at
  half weight, since a PC and a server both announce it). File sharing casts no vote (a NAS,
  or a PC sharing a folder). A host casts one vote per type, however many protocols it
  announced over. The votes weigh 40, below LLDP/CDP's 60 (see
  :doc:`link-announcements`), since anyone on the network can send them, and an app as well
  as a device advertises (a phone running a casting app, say).

Limits
------

These protocols are link-local multicast, so they appear only on captures taken on the
local network (a SPAN port, Wi-Fi, a monitored network's snapshots). The device says it and
nothing checks it. A capture with none of them simply has none.

API: ``GET /api/v1/files/{fileId}/hosts/{ip}/service-announcements``.
