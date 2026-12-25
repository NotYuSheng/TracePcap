Sample Files
============

The ``sample-files/`` directory contains example PCAP files and generator
scripts to help you test and explore TracePcap's features.

Included Files
--------------

.. list-table::
   :header-rows: 1
   :widths: 35 65

   * - File
     - Description
   * - ``atm_capture1.cap``
     - ATM network traffic sample. Useful for testing protocol parsing and
       multi-protocol support.
   * - ``free5gc.pcap``
     - 5G core network (free5GC) traffic sample. Demonstrates TracePcap's
       handling of GTP tunnelling and 5G control-plane protocols.
   * - ``demo_all_rules.pcap``
     - Crafted PCAP that triggers all 17 custom signature demo rules defined
       in ``signatures.sample.yml``. Use this to verify that custom signature
       matching is working correctly.
   * - ``dhcp_address_reuse.pcap``
     - One address held by two devices in turn: a Dell laptop until 10:59, then
       a Samsung phone that starts beaconing at 11:32. Shows each device as its
       own node, classified from its own traffic (see
       :doc:`features/address-reuse`). Regenerate with
       ``python3 sample-files/gen_dhcp_reuse.py``.
   * - ``office_showcase.pcap``
     - The small office (four VLANs, ``small_office.pcap``) plus the things the
       network map is best at showing: one address two phones held in turn, a
       laptop that moved to a new address, a Raspberry Pi whose requests for an
       address nobody answers, and a telnet login from the guest network to a
       camera. It also fills every section of the **Artifacts** tab: TLS
       handshakes with certificates (one self-signed and expired, on the NAS),
       plain-HTTP downloads (a driver ``.zip``, a firmware check, a ``curl`` call),
       cleartext logins (FTP, the NAS's web page, a printer's SMTP scan-to-email
       through the office's mail relay, with its PDF attached), and a mistyped name that gets NXDOMAIN. Every
       account, password and certificate is made up. The README's hero GIF is
       recorded on it. Regenerate with
       ``python3 sample-files/gen_small_office.py --showcase``.
   * - ``private_mac_week1.pcap``, ``private_mac_week2.pcap``
     - Two weekly snapshots: Bob's iPhone changes its private MAC between
       them, keeping its DHCP fingerprint and hostname; Carol's Pixel keeps
       its own. Add both to one network to see the suggestion (see
       :doc:`features/network-devices`). Regenerate with
       ``python3 sample-files/gen_private_mac_rotation.py``.
   * - ``two_sites_overlap.pcap``, ``two_sites_overlap_untagged.pcap``
     - Two sites, HQ and Branch, both on ``192.168.1.0/24``, in one capture:
       with VLAN tags, and without. TracePcap tells them apart by VLAN or by
       each site's DHCP server (see :doc:`features/overlapping-networks`).
       Regenerate with ``python3 sample-files/gen_overlapping_sites.py``.
   * - ``monitor_large/week1_baseline.pcap`` … ``week8_near_baseline.pcap``
     - Eight weekly captures from the **Office Audit demo scenario**. Used to
       demonstrate the Network Monitor, subnet detection, node role annotation,
       label staleness detection, and AI-generated insights. See below for full
       details.

Generating ``demo_all_rules.pcap``
------------------------------------

The generator script ``sample-files/gen_demo.py`` synthesises the demo PCAP
programmatically using Scapy. To regenerate it:

.. code-block:: bash

   pip install scapy
   python3 sample-files/gen_demo.py

The script produces ``sample-files/demo_all_rules.pcap``.

Walkthrough: Custom Signature Demo
------------------------------------

1. Import ``signatures.sample.yml``: on the **Settings** page open
   **Detection rules** → **Import**, choose the file, and click **Import**.

2. Upload ``demo_all_rules.pcap`` with **nDPI Analysis** enabled.

3. Once analysis completes, open the **Conversations** tab. You should see
   all 17 custom signature badges firing across the conversations.

4. Open the **Overview** tab to see aggregate signature match counts.

5. Explore the **Network Visualization** to see risk indicators on relevant
   nodes.

----

Office Audit Demo Scenario
--------------------------

The ``monitor_large/`` directory contains eight synthetic weekly captures that
model a realistic external audit engagement. The auditor receives one PCAP per
week from the client — no network documentation, no asset inventory. Everything
is pieced together from the traffic itself.

The external addresses are real public ones (the ISPs SingNet and StarHub, and
the hosting providers DigitalOcean and OVH), so the bundled offline ASN database
names their owners and Monitor raises ASN changes; the traffic itself is
synthetic.

Over the eight-week audit period, a string of internal policy violations
escalates and then subsides after an audit notice is issued.

Scenario Background
~~~~~~~~~~~~~~~~~~~

The network is a mid-sized office with four segments:

.. list-table::
   :header-rows: 1
   :widths: 20 20 60

   * - Subnet
     - Range
     - Purpose
   * - Staff workstations
     - ``10.0.1.0/24``
     - Employee desktops and laptops (corporate-managed)
   * - Servers
     - ``10.0.2.0/24``
     - File server (SMB), mail server (SMTP/IMAP), internal web server (HTTP)
   * - Printers / peripherals
     - ``10.0.3.0/24``
     - Floor printers (IPP/LPD)
   * - WiFi / BYOD
     - ``10.0.4.0/24``
     - Wireless access — both managed laptops and personal devices

Named Devices
~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 20 20 60

   * - Device
     - IP
     - Role
   * - Gateway
     - ``10.0.1.1``
     - Corporate router / internet gateway
   * - File Server
     - ``10.0.2.10``
     - Internal file server (SMB :445)
   * - Mail Server
     - ``10.0.2.20``
     - Internal mail server (SMTP :25, IMAP :143)
   * - Web Server
     - ``10.0.2.30``
     - Internal intranet (HTTP :80)
   * - Printer A / B
     - ``10.0.3.5`` / ``10.0.3.6``
     - Floor printers (IPP :631)
   * - WS_ALICE
     - ``10.0.1.10``
     - Alice — compliant employee, normal traffic throughout
   * - WS_BOB
     - ``10.0.1.11``
     - Bob — FTP exfiltration to external IP (weeks 4–6)
   * - WS_CAROL
     - ``10.0.1.12``
     - Carol — joins week 3; Telnet to file server (cleartext credentials)
   * - WS_DAVE
     - ``10.0.1.13``
     - Dave — joins week 5; normal new employee
   * - LAPTOP_BOB
     - ``10.0.4.20``
     - Bob's personal laptop on WiFi — WireGuard VPN bypass + BitTorrent (weeks 2–6)
   * - MOBILE_EVE
     - ``10.0.4.30``
     - Eve's personal mobile — joins week 4; remains on network through week 8
   * - SHADOW_DEV
     - ``10.0.4.50``
     - Unknown device (Raspberry Pi OUI); ARP-spoofs Bob's IP; weeks 5–6 only

Story Arc
~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 10 30 60

   * - Week
     - File
     - What happens
   * - 1
     - ``week1_baseline.pcap``
     - Clean baseline — normal office day. HTTP/HTTPS to internet, SMB to file
       server, SMTP/IMAP to mail server, DNS, print jobs. ~170 hosts.
   * - 2
     - ``week2_personal_laptop_vpn.pcap``
     - Bob's personal laptop (``dc:a6:32`` OUI — Raspberry Pi Ltd) appears on
       WiFi. Immediately starts a WireGuard VPN tunnel to an external endpoint,
       bypassing the corporate proxy. **Signals: MAC_ADDED, VPN_DRIFT new
       (WireGuard), ASN_CHANGE (DigitalOcean, the VPN server's hosting
       provider).**
   * - 3
     - ``week3_telnet_bittorrent.pcap``
     - Carol's workstation joins. Carol uses Telnet to connect to the file server —
       cleartext credentials visible in payload. Bob's laptop begins BitTorrent
       traffic. **Signals: MAC_ADDED (Carol), PROTOCOL_ADDED (Telnet),
       APP_ADDED (BitTorrent).**
   * - 4
     - ``week4_ftp_exfil_gateway_change.pcap``
     - Bob's workstation starts FTP transfers to ``51.79.200.1`` (external IP, not
       a known corporate server) — credentials and filename ``report_q4.pdf``
       visible in payload. ISP failover from SingNet to StarHub causes a
       gateway change. Eve's personal mobile joins WiFi. **Signals:
       PROTOCOL_ADDED (FTP), GATEWAY_CHANGE, ASN_CHANGE (StarHub, and OVH for
       the FTP server), MAC_ADDED (Eve's mobile).**
   * - 5
     - ``week5_shadow_device_arp_spoof.pcap``
     - An unknown device with a Raspberry Pi OUI (``b8:27:eb``) appears on WiFi
       with no hostname in DNS. It sends a gratuitous ARP claiming Bob's
       workstation IP — then connects to the file server over SMB using that
       identity. Dave's workstation joins normally. Because that MAC now holds
       **two IPs** (its own ``10.0.4.50`` and Bob's ``10.0.1.11``), opening the
       shadow device in the **Device Snapshot History** shows a
       "conflict — 2 IPs" badge — the *malicious* one-MAC-two-IPs case (week 6
       adds the benign multi-homed counterpart that raises the same badge).
       **Signals: MAC_ADDED (shadow device, Dave), IP_MAC_DRIFT CRITICAL
       (ARP spoof).**
   * - 6
     - ``week6_peak_violations.pcap``
     - Peak violation week. FTP exfiltration, BitTorrent, WireGuard VPN,
       Telnet, and the shadow device are all simultaneously active. Shadow
       device also uses Telnet to the file server. This week also lands **both**
       conflict demos. *IP overlap (one IP → two MACs):* a **branch-B office**
       reusing ``10.0.1.0/24`` becomes visible — ``10.0.1.10``/``.11``/``.12`` are
       each claimed by two devices at once (overlapping networks). *Device
       conflict (one MAC → two IPs):* the **file server becomes multi-homed** —
       ``FILESERVER`` (MAC ``00:aa:bb:cc:dd:10``) now also owns ``10.0.2.11`` for a
       backup service alongside its ``10.0.2.10``, so its **Device Snapshot
       History** shows a "conflict — 2 IPs" badge. This is *benign* multi-homing,
       the deliberate counterpart to week 5's *malicious* spoof (same badge,
       opposite intent).
       **Signals: MAC_ADDED (branch-B hosts; the violation protocols themselves
       persist from earlier weeks rather than appearing anew). Define a subnet over
       ``10.0.1.0/24`` to see the "possible overlapping networks" warning, and open
       ``FILESERVER`` in the Device Snapshot History to see the "conflict — 2 IPs"
       badge.**
   * - 7
     - ``week7_violations_drop_gateway_back.pcap``
     - Audit notice issued. FTP stops, BitTorrent stops, WireGuard stops, Telnet
       stops. Shadow device disappears. Gateway returns to the primary ISP.
       Bob's personal laptop stays connected but is idle.
       **Signals: GATEWAY_CHANGE (back to primary), ASN_CHANGE (SingNet
       again), VPN_DRIFT gone,
       MAC absent (shadow device), APP_ADDED gone (BitTorrent), Telnet gone.**
   * - 8
     - ``week8_near_baseline.pcap``
     - Near-baseline. All core violations resolved. Bob's personal laptop and
       Eve's mobile remain on the network — the personal-device policy has not
       been enforced. **Signals: none — stable.**

Policy Violations Summary
~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 35 15 50

   * - Violation
     - Weeks active
     - Evidence in capture
   * - WireGuard VPN bypass (LAPTOP_BOB)
     - 2–6
     - UDP :51820 to ``138.68.1.1``; WireGuard handshake payload
   * - BitTorrent P2P (LAPTOP_BOB)
     - 3–6
     - UDP :6881 BitTorrent DHT ping payloads
   * - Telnet to file server — cleartext (WS_CAROL)
     - 3–6
     - TCP :23 to ``10.0.2.10``; ``login: admin / Password: P@ssw0rd`` in payload
   * - FTP exfiltration to external IP (WS_BOB)
     - 4–6
     - TCP :21 to ``51.79.200.1``; ``USER ftpuser / STOR report_q4.pdf`` in payload
   * - Unauthorised shadow device (SHADOW_DEV, RPi OUI)
     - 5–6
     - MAC ``b8:27:eb:77:77:07``; no DNS hostname; accesses file server
   * - ARP spoofing — shadow device claims Bob's IP
     - 5
     - Gratuitous ARP: ``b8:27:eb:77:77:07`` announces ``10.0.1.11``
   * - Personal devices on corporate WiFi (LAPTOP_BOB, MOBILE_EVE)
     - 2–8
     - Consumer-OUI MACs on ``10.0.4.0/24``; no hostname in DNS

Generating the Office Audit PCAPs
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

The generator requires Scapy. The ``monitor_large/`` directory is pre-populated,
but you can regenerate the files at any time:

.. code-block:: bash

   pip install scapy
   cd sample-files
   python3 gen_monitor_large.py

Walkthrough: Office Audit Demo
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

**Step 1 — Upload and analyse all eight files**

Upload each ``week*.pcap`` file via the standard upload flow with nDPI analysis
enabled. Wait for all eight to reach status *Completed*. They are deleted by file
retention unless you untick **Delete after …** on the upload panel, but once they
are added to a monitored network (Step 3) they are kept with it either way.

**Step 2 — Create a Network Monitor session**

Navigate to **Monitor** → **New network** → name it
``Office Audit — Corp HQ`` and set the description to::

    Corporate HQ office network — weekly PCAP captures from the managed switch spanning eight weeks. Segment covers staff workstations, servers, printers, and BYOD WiFi.

The description is included in the LLM prompt when generating Network Insights,
giving the model useful context about the environment and capture method.

**Step 3 — Add the captures**

Open the network and click **Add a capture** (top right); add all eight files.
The Monitor orders them by capture time automatically, and change events appear
as soon as the second one is added: on this data, 164 *new device* events, plus
new apps and protocols, security alerts appearing and clearing, and two gateway
changes (weeks 4 and 7). The **Timeline** tab lists each capture with the changes
it brought.

**Step 4 — Define the subnets**

Open **Settings** (top right); the **Subnets** section is in the drawer. The
segments here are ``/24`` each, but the detector does not propose them: it scores
candidates by host density and prefers the tightest prefix that fits, so **Detect**
on ``week1_baseline.pcap`` (or **Scan All Snapshots**) proposes narrower ranges
such as ``10.0.1.64/26``, ``10.0.1.32/27`` and ``10.0.2.0/27``. Add the four
segments with **Add Manually** instead:

- ``10.0.1.0/24`` — Staff workstations
- ``10.0.2.0/24`` — Servers
- ``10.0.3.0/24`` — Printers / peripherals
- ``10.0.4.0/24`` — WiFi / BYOD

The **Addresses** tab under **Inventory** will now group all IPs by subnet.

**Step 5 — Annotate key devices**

Open **Inventory** and click a device (Devices tab) or an IP badge (Addresses tab)
to open its detail. Labels set here are saved against the **latest** capture
(week 8). There are two distinct fields — keep them separate:

- **Role label** (Details tab → *Role*) describes *what a host is* — its stable
  identity or function (e.g. "File Server (SMB)", "Alice — Staff Workstation").
  Saving a role label marks it as a **Manual label**. A manual label records the
  analyst's identity assignment; it is **not** a clean bill of health. Future
  deviating behaviour from that host is still detected and flagged, so do **not**
  bake time-bounded behaviour (violations, "FTP exfil weeks 4–6") into the label.
- **Notes** (Notes tab) is where behavioural observations belong — what the host
  *did*, when, and with what evidence. Notes are also fed to the LLM during
  insight generation.

Assign clean role labels to the named devices:

.. list-table::
   :header-rows: 1
   :widths: 18 32 50

   * - IP
     - Role label
     - Notes (behavioural observations)
   * - ``10.0.2.10``
     - File Server (SMB)
     - —
   * - ``10.0.2.20``
     - Mail Server (SMTP/IMAP)
     - —
   * - ``10.0.2.30``
     - Internal Web Server
     - —
   * - ``10.0.3.5``
     - Floor Printer A (IPP)
     - —
   * - ``10.0.3.6``
     - Floor Printer B (IPP)
     - —
   * - ``10.0.1.10``
     - Alice — Staff Workstation
     - Compliant throughout; useful as a "normal" baseline for comparison.
   * - ``10.0.1.11``
     - Bob — Staff Workstation
     - FTP exfiltration to ``51.79.200.1`` (``STOR report_q4.pdf``), weeks 4–6.
   * - ``10.0.1.12``
     - Carol — Staff Workstation
     - Joined week 3; Telnet to file server with cleartext credentials, weeks 3–6.
   * - ``10.0.4.20``
     - Bob's Personal Laptop
     - BYOD on corporate WiFi; WireGuard VPN bypass + BitTorrent, weeks 2–6.
   * - ``10.0.4.50``
     - *(leave unlabelled — see below)*
     - Optional, **after** running Suggest with AI: unknown device, RPi OUI
       ``b8:27:eb``, no DNS hostname, ARP-spoofs ``10.0.1.11``, SMB + Telnet to
       file server, weeks 5–6.

Leave ``10.0.4.50`` **without a role label** for now. Then use **Suggest with
AI** on it to see how the LLM characterises the device from its traffic
behaviour alone, with no human hint to anchor on (unusual OUI, ARP spoofing,
SMB + Telnet to internal servers, no hostname).

.. note::
   **Expected Suggest with AI result for** ``10.0.4.50``. The model should
   refuse to treat it as a sanctioned asset and instead flag it as an
   unidentified / rogue device — e.g. *"Unidentified host with a Raspberry Pi
   (``b8:27:eb``) OUI and no DNS hostname, exhibiting ARP spoofing and lateral
   SMB/Telnet access to the internal file server — likely an unauthorised or
   rogue device warranting investigation."* Exact wording varies by model, but a
   good answer picks up the unusual OUI, the missing hostname, the ARP anomaly,
   and the internal-server access. This is the payoff of leaving it unlabelled:
   the suggestion is the AI's blind characterisation, not an echo of your label.

**Step 6 — Watch a label go stale**

Roles are **per-snapshot**: a confirmed label is carried forward onto each new
snapshot and validated against the new pcap (see :doc:`features/network-monitor`
→ *Label Staleness Detection*). The File Server makes a clean demonstration.

1. Open **Timeline**, pick ``week2_personal_laptop_vpn.pcap`` in the list (or
   step to it with the arrows above the map), and click the ``10.0.2.10`` node on
   the map. In the **Role** section, confirm **File Server (SMB)**. This captures a
   week-2 baseline — SMB only, before Carol's Telnet.
2. Saving the label immediately carries it forward onto every later snapshot and
   re-validates each one. Because Carol begins Telnet to the file server in
   **week 3**, the week-3 classification is flagged straight away — no need to
   re-run anything.

The label is flagged:

- The **Timeline** shows a ``LABEL_STALE`` (WARNING) change under the week-3
  capture — *"Label may be stale: 10.0.2.10 (File Server (SMB)) — new protocol
  (TELNET)"*. It is the only stale label: the Step 5 labels sit on the latest
  capture, so there is nothing later for them to go stale against.
- Opening ``10.0.2.10`` on the week-3 map (or from **Inventory**) shows
  an amber **Stale** badge and a warning banner with **Update label** and
  **Dismiss — label is still correct** actions.

This is the lesson: a confirmed label silently becomes misleading as the host's
behaviour changes — your "File Server (SMB)" was also accepting cleartext Telnet
logins. Click **Dismiss — label is still correct** to accept the current snapshot's
behaviour as the new baseline, or **Update label** to revise it.

**Step 7 — Add external events**

Open **Timeline** and click **Outside event**, then **Add Event**, and log the
audit milestone that explains the behavioural shift. Each event has three fields:

- **Date & Time** *(required)* — when the real-world event actually happened, not
  when you are logging it. Set this to the start of the **week 7** capture window
  (the date of ``week7_violations_drop_gateway_back.pcap``) so the LLM can line
  the event up with the violation drop-off. The field pre-fills with the server's
  current time — change it to the event's real date.
- **Title** *(required)* — a short, scannable summary, e.g.
  *"Audit notice issued to staff — policy violations flagged for remediation"*.
- **Description** *(optional)* — longer context, e.g. *"IT/Security circulated a
  memo to all staff after preliminary audit findings; staff were told to cease
  unsanctioned services (VPN, BitTorrent, FTP, Telnet) pending remediation."*

To fix a mistake later — for example if you set the wrong date — click the
**pencil** icon on the event row to edit any field, or the **trash** icon to
remove it.

**Step 8 — Generate insights**

On the **Overview**, click **Generate Insights** in the **Insights** card. With
device roles and the external event in
context, the LLM should correlate the violation drop-off in week 7 with the
audit notice, identify the shadow device as the highest-severity finding, and
surface the lingering personal-device policy gap in week 8.

Adding Your Own PCAP Files
--------------------------

Place any ``.pcap``, ``.pcapng``, or ``.cap`` file in ``sample-files/`` and
upload it via the TracePcap UI. There is no restriction on the content —
any valid capture file is accepted.
