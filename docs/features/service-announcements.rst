Service Announcements
=====================

Devices on a local network advertise themselves so others can find them. TracePcap reads
three discovery protocols and keeps, per host, what each device said it is:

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
Matter), **Phone or tablet**, **Computer**, **File sharing** (SMB, AFP, NFS) or **Router**
(a UPnP internet gateway). Its model comes from the TXT keys ``md``, ``model``, ``ty``,
``usb_MDL``, ``am`` or ``product``, or ONVIF's ``hardware`` scope. Its name comes from
``fn`` or ``n``, ONVIF's ``name``, or its mDNS instance name.

Where it shows
--------------

- **Host details → What it advertises**: each protocol's kind, name, model, the services
  it advertised and its raw keys.
- **Device type**: a printer, camera, media device or smart-home device votes **IoT**, a
  router **Router**, a phone or tablet **Mobile**, and a computer **Laptop/Desktop** (at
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
