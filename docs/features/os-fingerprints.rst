OS Fingerprints
===============

TracePcap guesses each host's operating system passively, from the shape of its
TCP handshakes, the way `p0f <https://lcamtuf.coredump.cx/p0f3/>`_ does. Nothing is
sent: the guess comes from packets already in the capture.

What is read
------------

From each **SYN** (the host opening a connection, as a client) and **SYN-ACK** (the
host answering one, as a server):

- the initial TTL (the observed TTL, up to 35 hops below it);
- the IP options length, the MSS, the window size and its scale;
- the order of the TCP options (MSS, NOP, window scale, SACK, timestamps);
- a few quirks: Don't Fragment, a zero or non-zero IP ID, ECN, timestamps, and data
  on the SYN.

That is written in p0f's notation (``4:128:0:1460:64240,8:mss,nop,ws,nop,nop,sok:df,id+:0``)
and matched against two signature files, in order:

1. **TracePcap's own** (``osfp/tracepcap.fp``): a small set of current systems
   (Windows 10 and 11, Linux 4.x to 6.x, current Apple).
2. **p0f's database** (``osfp/p0f.fp``, LGPL 2.1, unmodified). It dates from around
   2014 to 2016, so a current system often matches an older family or a generic
   label ("Linux 2.2.x-3.x").

An exact match is preferred. Failing one, a match ignoring the quirks counts, at a
lower confidence.

Confidence
----------

=======================================  ==========
Match                                    Confidence
=======================================  ==========
TracePcap's signature, exact             80
p0f's, exact                             65
generic label (p0f's ``g:``)             20 lower
quirks ignored                           20 lower
=======================================  ==========

Each host keeps its best guess per side: the label its handshakes matched most often.

Where it shows
--------------

- **Host details → Operating system**: the guess, with what its packets showed, the
  signature they matched and how many packets, and an **override**: the analyst's
  answer, shown in place of the guess for this capture. (There is no evidence trail
  here, since nothing re-weighs the guess from it, and the override isn't carried to
  later captures in the Network Monitor yet.)
- **A tool, not an OS**: p0f knows some tools' handshakes (Nmap's SYN scan, for
  example). Such a match is shown as a warning on the host, not as its OS.
- **The story, the checks and the chat**: the host's best guess (an exact Windows
  or Unix match at 60% or more, its own SYNs first) and any tool it matched go on
  the knowledge board, so the story and the checks reason with it, and the capture chat's *Host* tool returns it. Monitor's OS-change events use the same choice.
- **Reports**: the OS beside the device type in *Hosts, by network*.
- **Device type**: a client's Windows guess votes for a desktop, iOS or Android for
  mobile, and Apple's shared macOS / iOS stack splits its vote between the two,
  weighted by confidence and below what a device says about itself (LLDP, CDP).
  Linux casts no vote: it runs on anything. An address used by more than one device
  in turn is classified per device without this vote, since a guess isn't tied to one
  of them.

- **Honeypots**: a server whose banners claim one OS family while its SYN-ACKs are
  another's (a "Windows" SMB server on a Linux stack, as Dionaea is) is an *OS
  mismatch* signal for the honeypot check (see
  :doc:`../architecture/investigation-framework`).
- **Network Monitor**: a device (same MAC) whose handshakes fingerprint as another OS
  family than in the previous snapshot raises a WARNING ``OS_CHANGED`` event (see
  :doc:`network-monitor`).

Limits
------

A stack can be tuned or imitated, and middleboxes (a proxy, a VPN, a load balancer)
answer with their own handshake, so the guess is evidence, not a verdict. Traffic
already open when the capture began has no handshake to read. An ICMP error quoting a
SYN is never read as the handshake of the router that sent it.

API: ``GET /api/v1/files/{fileId}/hosts/{ip}/identity`` (``osGuesses``).
