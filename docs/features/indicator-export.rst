Indicator Export
================

A capture's indicators of compromise, exported as files you can feed to MISP, OpenCTI or a
firewall's block list, offline. Open a capture's **Capture** tab and choose **Export
indicators**: a side drawer lists them, with **STIX 2.1 bundle**, **CSV** and **JSON**
downloads at the bottom, and a **For sensors** menu with a Zeek Intel file and plain block
lists (downloading needs the *Download report* permission).

What is exported
----------------

Only what the investigation concluded, never every address in the capture:

- **C2 servers** (the C2 check): the address, at confidence 90 when traffic measured it
  and 80 from an IDS rule, or 40 when the C2 is only suspected (corroborated, with no
  rule). Then:

  - the **URLs** the IDS alerts on it fired on, and their hosts as **domains**;
  - the SSH server's **HASSH**;
  - as context, at low confidence (exported as *anomalous*, not *malicious*): the TLS
    **server names** (SNI, at most 40, since a CDN address hosts other sites) and the
    clients' **JA3** and **JA4** (30, since a client's fingerprint is its TLS stack, which
    every host with the same browser or Windows version shares). Don't block on these
    alone.
- **A honeypot's attacker's C2** (confidence 60), with the same traffic detail.
- **Remote-access servers** (confidence 60), such as a NetSupport or AnyDesk relay, with
  the same traffic detail.
- **Downloaded files**: their **SHA-256** (confidence 60) and the URL they came from (50).

Each indicator says where it came from (one line per check that named it), when it was
first and last seen, the malware families the C2 check named, and the ATT&CK techniques the
same checks tagged (see :doc:`mitre-attack`). One indicator named by several checks takes
the highest confidence and the widest time span.

**Nothing inside the network.** An address inside the network (see
:doc:`network-address-config`), or a loopback, link-local or unspecified one, is left out,
and so is a URL or name pointing at one ("localhost", a ``.local`` name). A honeypot that
fetches from itself, for example, gives its files' hashes but not its own URLs, since a
block list must never take them.

Formats
-------

**STIX 2.1 bundle** (``tracepcap-stix-<fileId>.json``):

- TracePcap as the identity;
- an **indicator** and a **sighting** per indicator, the sighting with its first and last
  seen;
- the malware families as **malware** objects and the ATT&CK techniques as
  **attack-patterns**;
- **indicates** relationships from each indicator to them.

Patterns use STIX's own objects (``ipv4-addr``, ``domain-name``, ``url``,
``file:hashes.'SHA-256'``). JA3, JA4 and HASSH have none, so they use custom ones
(``x-tls-fingerprint:ja3``, ``x-ssh-fingerprint:hassh``). Object ids are derived from their
content, so exporting the same capture again gives the same ids, and a re-import updates
instead of duplicating: each object keeps its ``created`` time (an indicator's first
sighting) and only ``modified`` moves, as STIX's versioning asks.

**CSV** (``tracepcap-indicators-<fileId>.csv``): one row per indicator, with ``type``,
``value``, ``confidence``, ``first_seen``, ``last_seen``, ``malware``, ``techniques`` and
``sources``. A value starting with ``=``, ``+``, ``-``, ``@``, a tab or a carriage return is
prefixed with ``'`` so a spreadsheet doesn't run it as a formula; a script feeding a block
list should strip a leading ``'``.

**JSON** (``tracepcap-indicators-<fileId>.json``): the same list as the API returns.

For sensors
-----------

These hold only the **malicious** indicators: confidence 50 or more, the line the STIX bundle
uses for *malicious-activity*. A suspected C2 (40), and the server names and TLS fingerprints
seen with a C2, are context to look into, not something to alert or block on.

**Zeek Intel file** (``tracepcap-zeek-intel-<fileId>.dat``), for a Zeek sensor's Intel
framework: addresses (``Intel::ADDR``), domains (``Intel::DOMAIN``), URLs (``Intel::URL``,
without the scheme, as Zeek matches them) and file hashes (``Intel::FILE_HASH``). It's
tab-separated, with only the base meta fields (``meta.source`` names the capture, ``meta.desc``
gives the confidence, malware and sources), so it loads with no extra scripts:

.. code-block:: zeek

   @load frameworks/intel/seen
   redef Intel::read_files += { "/opt/zeek/intel/tracepcap-zeek-intel.dat" };

Matches appear in ``intel.log``. A file hash matches only if the sensor computes SHA-256
(``@load frameworks/files/hash-all-files`` with SHA-256 enabled). Zeek has no type for JA3,
JA4 or HASSH, so they're left out.

**Block lists**, one value per line, nothing else:

- ``tracepcap-blocklist-addresses-<fileId>.txt``: the malicious IPv4 and IPv6 addresses, for
  a firewall's address list.
- ``tracepcap-blocklist-domains-<fileId>.txt``: the malicious domains, for a DNS filter or
  proxy. Server names seen on a C2's address stay out, since a CDN address hosts other sites.

API
---

- ``GET /api/v1/files/{fileId}/indicators``: the list.
- ``GET /api/v1/files/{fileId}/indicators/json``: the JSON file.
- ``GET /api/v1/files/{fileId}/indicators/csv``: the CSV file.
- ``GET /api/v1/files/{fileId}/indicators/stix-bundle``: the STIX 2.1 bundle.
- ``GET /api/v1/files/{fileId}/indicators/zeek-intel``: the Zeek Intel file.
- ``GET /api/v1/files/{fileId}/indicators/blocklist/addresses`` and ``…/blocklist/domains``:
  the block lists.
