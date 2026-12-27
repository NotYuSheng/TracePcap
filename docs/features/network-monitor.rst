Network Monitor
===============

The Network Monitor enables black-box network characterisation from a series of
PCAP captures — no prior knowledge of the network is required. You feed in one
or more PCAPs, and the tool builds an inventory, maps topology, and tracks how
the network changes over time, starting entirely from observed traffic.

Rather than analysing a single file in isolation, you group related PCAPs into
a **Network**, add them as **Snapshots**, and let the engine compare consecutive
snapshots to surface behavioural changes as prioritised **Change Events**.

This is different from a traditional blue-team SIEM or IDS. There is no
persistent sensor, no pre-existing asset inventory, and no assumed knowledge of
the network under review. The Monitor is designed for situations where you are
*producing* that documentation — audits, assessments, incident investigations,
or repeated capture sessions on an unfamiliar network.

Overview
--------

- Group any number of PCAP files into a named network.
- Snapshots are automatically ordered by capture start time — you can add them
  in any order.
- Each time a snapshot is added, the engine compares it against its chronological
  predecessor and emits change events.
- Events are shown in a filterable feed with severity badges, mark-as-reviewed
  workflow, and free-text notes.
- Drift panels show which devices, protocols, applications, and IP addresses are
  active, absent, or newly appeared across snapshots.
- A network diagram overlays change highlights on the topology graph for each
  snapshot, accessible by clicking any row in the Capture Timeline.
- Subnets can be defined or auto-detected to group IP addresses in the IP
  Addresses drift panel. A subnet is flagged with a **possible overlapping
  networks** warning when one of its member IPs is claimed by more than one MAC
  in a single capture — see `Overlapping-network detection`_ below.
- Devices and IP addresses can be annotated with **role labels** (manually or
  via AI suggestion) to provide operational context. Confirmed labels are
  automatically flagged **stale** when the underlying node's behaviour later
  drifts from what it was at label time. Subnet definitions work the same way.
  See :doc:`label-staleness` for exactly how the flag is raised.
- **External Events** log real-world events (maintenance windows, firmware
  upgrades) with timestamps for correlation against network changes.
- **Analyst Annotations** record free-text notes that feed into the AI story.
- **Story** has the AI investigate a range of captures (the whole timeline by
  default) and write how the network changed, correlating change events with
  roles, external events and analyst notes (see `Story`_).

Getting Started
---------------

1. Navigate to **Monitor** in the top navigation bar.
2. Click **New network** and give it a name and optional description.
3. Click the network's name in the table to enter the detail view, or use
   **Add the first capture** on its row.
4. Click **Manage PCAPs** to open the PCAP management modal, then **Add PCAP**
   and select a file that has already been analysed (status: *Completed*).
   Repeat for each capture. The same modal lets you **remove** a snapshot from
   the network later.
5. Change events appear automatically once two or more snapshots exist.

The Networks Page
-----------------

**Monitor** lists every network in one table. Click anywhere on a row to open
the network:

- **Status**, one per network:
  - **No captures yet**;
  - **Baseline set** (one capture, nothing to compare yet);
  - **N changes to review** or **N critical to review**;
  - **Up to date**.
- **Captures**: one dot per capture, oldest first. The colour is the most
  severe change it brought: blue for the baseline, green for none, amber for
  changes, red for a critical change.
- **Last capture**: when it was captured, and its file.
- **Devices**: how many devices the network has seen.
- **One next action** per row: **Review**, **Add a capture** or **Open**.
  **Add a capture** is always there, beside **Review** too.
  **Rename** and **Delete** are in the row's **⋯** menu.

Chips filter the table to **Needs review** or **No captures**, and the search
box matches network names.

A Network's Page
----------------

A network's page has the same layout as a capture's analysis (see
:doc:`analysis-navigation`):

- **The bar on top** shows the network's name and its captures' date range.
  It also has how many changes are waiting (click it to open them), a refresh
  button, **Settings** and **Add a capture**.
- **Settings** opens a drawer with what you maintain: **Expected state**
  (baseline definitions), **Subnets**, and buttons for when a device counts as
  gone (the inactivity rule), the network's detection rules, and address and
  device labels, plus how often the page refreshes.
- **The rail down the left** has its tabs: **Overview**, **Timeline** (with
  the count to review), **Story**, **Inventory** and **Artifacts**.
- **Overview** puts it together: capture, device and to-review counts, what
  changed in the latest capture (mark items reviewed there), the **network map
  of the latest capture** with its changes marked, the gist of the latest
  **Story** (with a link to it), and the traffic chart.

  Switch the map from **Latest capture** to **Whole timeline** to also draw,
  faded, every device seen in an earlier capture and not in the latest, each on
  the last address it held, with the list of them under the map. The slider
  narrows it to a range of captures, and **All captures** widens it again. With
  **Fade by how long ago** on (the default), the longer ago a device was last
  seen, the fainter it is drawn, by the captures' start times: one seen just
  before the last capture is half faded, one seen only at the start of the range
  is almost gone. Off, they are all equally faint. The choice is kept in your
  browser.
- **Timeline** is everything that happened to the network on one time axis,
  newest first: each capture with the changes it brought (review them in
  place) and any notes attached to it, plus outside events and notes where they
  fall. Chips narrow it to changes, captures, or notes and events; **Note** and
  **Outside event** add one, and **Manage captures** removes them. Beside the
  list is **the picked capture** (see `Capture Details`_): its network map and
  everything else about it, in tabs. Pick a capture in the list, or step with
  the arrows or ← →.
- **Inventory** is one card with four tabs: **Devices**, **Addresses**,
  **Apps and protocols**, and **ATT&CK**.

The section is in the address (``?section=timeline``), so a link can open a
network straight on its timeline. Older links still work: ``changes``,
``captures`` and ``notes`` open the Timeline, ``insights`` the Story, and
``setup``, ``expected`` and ``subnets`` open Settings.

.. note::
   Only files with status **COMPLETED** can be added as snapshots. Upload and
   analyse the file first via the standard PCAP upload flow.

Change Detection Signals
------------------------

The engine runs seven independent detection passes when comparing two consecutive
snapshots:

Signal 1 — Device (MAC) Drift
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Tracks which hardware devices (identified by MAC address) appear or disappear.

- **MAC_ADDED** (WARNING) — a MAC address present in the new snapshot was not
  seen in the previous one. Payload includes IP, manufacturer, and device type.
- Devices that disappear are shown as **absent entities** in the Devices drift
  panel (quiet or no longer seen, per the network's inactivity rule) rather than as
  change events, since a host going offline is expected behaviour.

Signal 2 — IP ↔ MAC Binding Drift
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Detects changes in the IP-to-MAC mapping, which can indicate DHCP activity or
ARP cache poisoning:

- **IP_MAC_DRIFT / WARNING** — the same MAC address now holds a different IP
  address (DHCP reassignment).
- **IP_MAC_DRIFT / CRITICAL** — the same IP address is now claimed by a
  different MAC address (potential ARP spoofing). This signal is emitted
  independently of the DHCP warning so that a device simultaneously changing
  its own IP and spoofing another cannot suppress the critical alert.

Signal 3 — ISP / ASN / Gateway Change
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Monitors external connectivity by tracking public IP addresses and their
associated autonomous systems:

- **ASN_CHANGE** (INFO) — a new Autonomous System appears in the external
  traffic (new CDN, cloud provider, or peering partner).
- **GATEWAY_CHANGE** (CRITICAL) — the top-traffic external IP (used as a
  gateway heuristic) changes between snapshots. This can indicate ISP failover,
  a routing change, or a man-in-the-middle scenario.

Both carry the organisation and its type (VPN, Cloud / CDN, Hosting, ISP…,
see :ref:`organisation-type`), so a gateway that moves from an ISP to a
hosting provider reads as such, in the event list and in what the story and
the investigation agent are given. ASN and organisation come from the bundled
offline database, so these events fire offline too.

Private addresses (RFC 1918: ``10.0.0.0/8``, ``172.16.0.0/12``,
``192.168.0.0/16``), loopback, and link-local addresses are excluded from
external IP analysis.

Signal 4 — Protocol / Application / VPN Drift
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Tracks which protocols, nDPI application names, and VPN risk fingerprints
appear or disappear:

- **PROTOCOL_ADDED** (INFO) — a network protocol not seen before appears.
- **APP_ADDED** (INFO or WARNING) — a new application appears; VPN-related
  app names are elevated to WARNING.
- **VPN_DRIFT / CRITICAL** — a VPN appears in the new snapshot: an application
  nDPI files under its VPN category (WireGuard, OpenVPN, IPsec, Tailscale…),
  named on the event, or an nDPI risk that names a VPN.
- **VPN_DRIFT / WARNING** — a VPN that was present is no longer seen (someone
  stopped using it).

Removed protocols and applications are surfaced as absent entities in the drift
panels rather than as events.

Signal 5 — Label Staleness
~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Validates analyst-confirmed **role labels** as the network evolves. Roles are
per-snapshot: when a new snapshot is added, each confirmed classification on the
previous snapshot is **carried forward** as the expected role, and the new pcap's
observed properties (MAC, dominant protocols, external organisations) are compared
against the previous snapshot's baseline (see `Node Role Annotation`_).

- **LABEL_STALE** (WARNING) — a carried-forward label no longer matches the new
  snapshot on at least one watched field: the MAC changed, a new dominant protocol
  appeared, or the node started contacting a new external organisation. The payload
  records the label and exactly what changed.

Because validation runs at ingest, this fires automatically the moment a new
snapshot introduces drift — no manual re-check. See `Label Staleness Detection`_
for the analyst workflow (amber warning, *Update label* / *Dismiss*).

Overlapping-network detection
-----------------------------

RFC 1918 private ranges (``10.0.0.0/8``, ``192.168.0.0/16``, ``172.16.0.0/12``)
are non-unique by design, so a single capture point can observe **two different
L2 networks that reuse the same range** — for example a multi-site NAT hub where
two branches both use ``192.168.1.0/24``, a VPN underlay and tunnel on the same
range, or reused VLAN/VRF addressing. When that happens, a subnet definition
would blend both networks: one label applies to hosts in both, and composition
becomes a meaningless mix.

TracePcap flags this with a **possible overlapping networks** warning on the
subnet — a red badge on the subnet row and an explanatory banner in the subnet
detail modal listing the conflicting IP and MACs.

**How it is detected.** The tell is a single **IP claimed by more than one MAC
within one capture**. There is no benign reason for two devices to answer for the
same address at once, so this is a high-confidence, deterministic signal (no LLM,
no heuristic scoring). Every snapshot of the network is checked — not just the
latest — because overlaps are often transient (a shadow device that appears then
leaves), and the warning names the snapshot in which the conflict was seen.

**Why only this signal.** Two overlapping networks are otherwise
*indistinguishable* from capture data alone — a bare set of IPs carries nothing
that partitions it into two networks. The IP↔MAC conflict is the one unambiguous
tell that survives to the data layer. Accordingly the detector is intentionally
quiet: it flags only this case and stays silent when there is no conflict.
**Absence of a warning is not a claim that a CIDR is a single network** — only
that there is no evidence to the contrary. VLAN tags, which would disambiguate
more cases, are not currently captured (they are only present on trunk-port
captures and are not yet parsed).

.. note::

   This requires the capture to actually contain the conflicting frames (the same
   IP sourced from two MACs). The bundled demo exercises it two ways:

   - **Genuine overlap** — ``week6_peak_violations.pcap`` adds a *branch-B office*
     that reuses HQ's range: ``10.0.1.10``, ``10.0.1.11`` and ``10.0.1.12`` are
     each claimed by two devices at once (an HQ workstation and a branch-B host).
   - **ARP spoof** — ``week5_shadow_device_arp_spoof.pcap`` has the shadow device
     ``b8:27:eb:77:77:07`` claim Bob's IP ``10.0.1.11`` (identical at layer 2 to an
     overlap).

   Define a subnet over ``10.0.1.0/24`` and the warning appears on the relevant
   snapshot, even after later clean weeks are added. See :doc:`../sample-files`.

Device address conflict (one MAC, multiple IPs)
-----------------------------------------------

The overlapping-network warning above is the *IP-side* view — one **IP** claimed
by more than one **MAC**. The **device (MAC) view** surfaces the mirror image:
one **MAC** that owns more than one **IP** within a single snapshot.

Open a device in its **Device Snapshot History** and any snapshot where that MAC
answered ARP for two or more addresses carries a **"conflict — N IPs" badge**,
listing the IPs it held at that capture point.

**How it is detected.** Same authoritative signal as the overlap warning — ARP
ownership claims (``arp.src.hw_mac`` ↔ ``arp.src.proto_ipv4``), *not* the IP-layer
``eth.src`` (a routed host's frames carry the gateway's MAC, which would falsely
attribute every off-subnet IP to the router). Distinct ``proto_ipv4`` values for
one ``hw_mac`` in a snapshot are recorded as the conflict.

**Benign vs. malicious — same badge, read the context.** Unlike the IP-side
overlap, one MAC holding several IPs has *legitimate* causes: a multi-homed
server with a service/alias IP, a router or bridge with a foot in two subnets, or
a host mid-DHCP-renewal. It can equally be an attacker — an ARP spoofer claiming
a victim's IP alongside its own. The badge reports the fact; the analyst reads
intent from the rest of the snapshot. Both appear in the demo:

.. note::

   - **Benign multi-homing** — ``week6_peak_violations.pcap`` makes the file
     server multi-homed: MAC ``00:aa:bb:cc:dd:10`` owns both ``10.0.2.10`` and a
     new backup-service alias ``10.0.2.11``. Its Device Snapshot History shows
     "conflict — 2 IPs".
   - **Malicious spoof** — ``week5_shadow_device_arp_spoof.pcap`` has the shadow
     device ``b8:27:eb:77:77:07`` claim both its own ``10.0.4.50`` and Bob's
     ``10.0.1.11``, raising the identical badge for the opposite reason.

   See :doc:`../sample-files`.

Signal 6 — New ATT&CK Technique
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Raises a WARNING ``ATTACK_TECHNIQUE_NEW`` event when a capture shows a MITRE
ATT&CK technique that **no earlier capture of the network** showed, such as
"New ATT&CK technique on this network: T1219 Remote Access Software (Command and
Control)". Earlier means every snapshot before it, not just the previous one: a
technique that comes and goes is new only the first time. The techniques are the
capture's ATT&CK tab's, after the analyst's calls on it (see :doc:`mitre-attack`);
tactic-only tags are left out.

Each snapshot's techniques are read once, in the background after the capture is
added (reading them investigates the capture), so the event appears a moment after
the capture's other changes. Networks from before this have their captures read the
first time their ATT&CK tab is opened. When a capture is added between two others, or
removed, the events are reconciled: a later capture's event is taken back if the
technique is no longer new there, and one that still holds keeps its reviewed flag
and notes. A capture whose techniques couldn't be read shows ``?`` in the grid, and
nothing after it is marked new, since it may have shown the technique first; it is
tried again ten minutes on, when the network next changes or its ATT&CK tab is
opened. A capture is read once: a dismissal, a re-analysis or a changed detection
rule after that doesn't change its techniques or take back its event (mark it
reviewed).

Signal 7 — OS Change
~~~~~~~~~~~~~~~~~~~~

Raises a WARNING ``OS_CHANGED`` event when a device (the same MAC) fingerprints as
another OS family than in the previous snapshot, from its TCP handshakes (see
:doc:`os-fingerprints`): Windows before, Linux now. Only confident, exact guesses on
both sides count (confidence 60 or more, quirks matched), and only the family (Windows
or Unix), not the version or the signature files' spelling of one OS, so an update
doesn't raise it. A device is a MAC on exactly one address inside the network in each
capture: a router's MAC fronts every off-subnet address, so it's never compared. A
reinstall, a dual boot, a VM behind a shared MAC, or a spoofed MAC would raise it.

Severity Levels
---------------

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Severity
     - Meaning / examples
   * - **CRITICAL**
     - Requires immediate attention. Examples: IP claimed by a different MAC
       (possible ARP spoof), gateway IP changed, VPN fingerprint newly appeared.
   * - **WARNING**
     - Notable change worth investigating. Examples: new device on the network,
       MAC address obtained a different IP, VPN fingerprint disappeared, VPN
       app detected, a confirmed role label drifted from its baseline.
   * - **INFO**
     - Informational. Examples: new ASN or cloud provider seen, new protocol or
       application appeared.

The status on the Monitor networks page counts only **unreviewed** critical
and warning events, so resolved events do not inflate the numbers.

Change Event Feed
-----------------

The event feed on the network detail page lists all change events in reverse
chronological order. Each event shows:

- Severity badge (CRITICAL / WARNING / INFO)
- Change type and a human-readable description
- From / to snapshot labels
- Detected-at timestamp
- Reviewed checkbox and free-text notes field

Filtering
~~~~~~~~~

The feed can be filtered by:

- **Severity** — CRITICAL, WARNING, INFO, or ALL
- **Change type** — MAC_ADDED, IP_MAC_DRIFT, ASN_CHANGE, GATEWAY_CHANGE,
  PROTOCOL_ADDED, APP_ADDED, VPN_DRIFT, LABEL_STALE (only the types present in
  the current data are listed)
- **Reviewed status** — Unreviewed (default), Reviewed, or All

The badge count in the filter bar reflects the current filter selection.

The **Timeline** list also takes a window of days (**From** / **to**, on your
display clock): it keeps the captures, notes and outside events that fall in it.
**Any time** clears it.

Correcting a capture's time
~~~~~~~~~~~~~~~~~~~~~~~~~~~

A network's captures are ordered by when they start, read from their first
packet. A capture recorded on a wrong clock lands in the wrong place, and is then
compared with the wrong neighbours. Open it on the Timeline, go to
**Context & notes**, and choose **Correct the time** to set when it really
started. The capture moves to its place, and the changes along the timeline are
worked out again; a change that comes back the same (same capture, kind and
thing) keeps its review and notes. The capture shows the time was set by hand,
and **Use its own time again** puts it back.

Marking as Reviewed
~~~~~~~~~~~~~~~~~~~

Click the checkbox on any event to mark it as reviewed. Add a note to record
the reason (e.g. "Known DHCP lease renewal — expected"). The network's
status on the networks page updates on its next refresh.

Capture Details
---------------

The capture picked in the Timeline fills the right of the page, compared with
the capture before it. ‹ › (or ← →) step through the captures, and **Open the
capture** opens it in analysis mode (conversations, story, files). It has six
tabs:

- **Map** — the same network diagram as the analysis page's Network tab: traffic
  counts with busiest pairs and the matrix, the node limit, filters, colour edges
  by, groups, draw.io download, node labels, fullscreen and the play bar. The
  changes this capture brought are highlighted (see `Network Diagram Overlay`_).
  Under it, the devices **gone since the capture before** are listed; **Show them
  on the map, faded** draws them where they were, and hovering one in the list
  rings it on the map. The map's filters stay as you step between captures; its
  edits (groups, names, moved devices) belong to that capture, the same as in
  analysis mode.
- **Changes** — the change events produced when this capture was compared with
  the one before: severity, kind and reviewed filters, search, and pages.
- **Security** — the capture's security signals: IDS alerts, flow risks, custom
  rule matches and detected file types.
- **Subnets** — per-capture subnet overrides (see `Per-Snapshot Subnet Overrides`_).
- **Context & notes** — free-text fields for capturing what was happening during
  this capture (sent to the AI when it writes the story).
- **Story of this capture** — opens the Story tab on this one capture (see
  `Story`_ below).


Drift Panels
------------

Three drift panels on the network detail page give a cross-snapshot summary.
All three panels have a **search box** at the top to filter by name.

Active, quiet, and no longer seen
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Every device, IP, protocol, and application in the panels is in one of three states:

- **Active** — present in the latest capture.
- **Quiet** (dashed badge) — missing from the latest capture, but still within the
  network's inactivity rule. It may simply not have communicated during that capture.
- **No longer seen** (greyed out, struck through) — past the inactivity rule.

The rule is set per network: open the network and click **Settings**. Choose how to
count:

- **Captures** — no longer seen once missing from the last *N* captures. Suits
  irregular capture schedules.
- **Days** — no longer seen once not seen for more than *N* days before the latest
  capture. Suits regular schedules. It counts from the latest capture's start, not
  from today, so reviewing an older set of captures still works.

The default is **captures, 1**: no longer seen as soon as something is missing from the
latest capture. That is how the panels behaved before the setting existed, so a
network looks the same until you change it. For example, with weekly captures and a
rule of *3 captures*, a printer nobody used this week shows as quiet, while a laptop
missing for three weeks shows as no longer seen.

Devices Panel
~~~~~~~~~~~~~

Shows all MAC addresses seen across all snapshots. Each device badge is
colour-coded (deterministic hue per MAC). Click a badge to open the **Device
History Modal**, which shows:

- Role label and AI suggestion controls (see `Node Role Annotation`_)
- Latest manufacturer, device type, TTL, and confidence score with classification
  signal breakdown
- **Snapshot History** table — IP address, device type, protocols, and
  applications per snapshot (paginated; use ← → arrow keys to page)
- **Notes** tab — free-text notes persisted globally for this device

Devices missing from the latest snapshot appear **quiet** (dashed) or **no longer
seen** (greyed out, struck through), depending on the network's inactivity rule (see
`Active, quiet, and no longer seen`_).

Protocols & Applications Panel
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Shows all protocols and nDPI application names seen across all snapshots.
Entries missing from the latest snapshot are quiet or no longer seen, as above. Click any badge to open the
**Entity Detail** modal showing stats for that protocol or application in the
latest snapshot, and its capture history across all uploaded files.

ATT&CK Panel
~~~~~~~~~~~~

A grid of the ATT&CK tactics (rows) across the network's captures (columns), each
cell the number of techniques that capture showed under that tactic; an amber dot
marks one new to the network. Click a cell to list its techniques in the side
drawer, with a link to that capture's ATT&CK tab. ``…`` marks a capture still being
read, and ``?`` one whose techniques couldn't be read.

IP Addresses Panel
~~~~~~~~~~~~~~~~~~

Shows all IP addresses observed in conversation endpoints across all snapshots.
When subnet definitions exist (see `Subnet Definitions`_), IPs are grouped by
matching CIDR with the subnet label as a header; unmatched IPs fall into an
"Unmatched" group. Without subnet definitions, IPs are split into **Private**
and **Public**.

Click any IP badge to open the **Entity Detail** modal, which shows:

- Role label and AI suggestion controls
- Device classification (manufacturer, device type, TTL, confidence) from the
  latest snapshot
- **Snapshot History** table — MAC address (with "changed" badge if it changed
  between snapshots), manufacturer, device type, protocols, and applications per
  snapshot
- **Notes** tab

Addresses missing from the latest snapshot follow the same quiet / no longer seen rule.

Private IP Overrides
~~~~~~~~~~~~~~~~~~~~

By default, TracePcap classifies addresses according to RFC 1918
(``10.0.0.0/8``, ``172.16.0.0/12``, ``192.168.0.0/16``) and RFC 6598
(``100.64.0.0/10``). Some networks use public IP address space internally
(e.g. a terminal that is assigned a routable address but is physically
on a private LAN). Private IP Overrides let you reclassify any public IP
or CIDR range as internal so that change-detection and IP grouping treat
it correctly.

**How to add an override:**

1. Open the network detail page and scroll to the **IP Addresses** drift panel.
2. Expand the **Private IP Overrides** section at the bottom of the panel.
3. Enter an IP address (e.g. ``203.0.113.42``) or a CIDR range
   (e.g. ``203.0.113.0/24``). A bare IP is stored as a ``/32`` (or ``/128``
   for IPv6).
4. Optionally enter a label (e.g. ``Branch Office Router``).
5. Click **Add override**.

Overrides take effect immediately. Matching IPs move from the **Public**
group into the **Private** group (or into the appropriate subnet group if
subnet definitions are also configured). They are also excluded from
ASN/gateway change analysis — so a gateway change involving an overridden
IP will not generate a ``GATEWAY_CHANGE`` or ``ASN_CHANGE`` event.

Overrides are global across all networks. To remove one, click the trash
icon next to it in the list.

.. note::

   Overrides affect IP *classification* only. Traffic to and from overridden
   addresses is still captured, analysed, and displayed normally.

Baseline Definitions
--------------------

Baseline Definitions let you declare *expected* entities so that their presence
does not generate change events. Defined entries are checked during change
detection and suppressed if they match.

Supported definition types:

.. list-table::
   :header-rows: 1
   :widths: 20 80

   * - Type
     - What it suppresses
   * - ``DEVICE``
     - A known MAC address (e.g. a permanent workstation)
   * - ``IP_MAC_BINDING``
     - A known IP-to-MAC pair (e.g. a statically assigned server)
   * - ``GATEWAY``
     - A known gateway IP
   * - ``PROTOCOL``
     - A protocol name that is always expected
   * - ``APP``
     - An application name that is always expected
   * - ``VPN_FINGERPRINT``
     - A VPN risk string that is intentional (e.g. a corporate VPN)

To add a baseline entry, click **Add Baseline** in the Baseline Definitions
panel and fill in the type, entity key, optional value, and notes.

Subnet Definitions
------------------

Subnet Definitions let you declare the CIDR structure of the network under
review. Because the Monitor works from traffic alone, subnets are either
inferred automatically or entered manually.

**Scan All Snapshots** — runs detection across every snapshot in the network
and scores candidates by **consistency** (how many snapshots the subnet appears
in). Results include a density score (observed hosts ÷ subnet capacity) and a
consistency badge (e.g. "3/4 snapshots"). Single-snapshot candidates are flagged
in amber.

**Detect from snapshot** — select one snapshot and click **Detect** to infer
candidates from that capture alone.

**Add manually** — enter any CIDR (e.g. ``10.14.0.0/16``) with an optional
label (e.g. ``OT Floor — Level 2``) and description.

Detection algorithm
~~~~~~~~~~~~~~~~~~~

The scanner collects all private IP addresses (RFC 1918) seen in host
classifications for the selected snapshot(s). For each IP, candidate CIDRs at
every prefix length from /20 to /29 are scored by host density. A greedy
non-overlapping selection picks the highest-density candidates, preferring
tighter prefixes.

**Limitations:**

- Prefix range /20–/29 only — very large blocks (/8–/19) and point-to-point
  links (/30–/32) are outside the search range.
- No routing topology awareness — the algorithm has no knowledge of VLANs or
  gateway assignments.
- Segments with fewer than 3 classified hosts will not appear.
- Only hosts that generated enough traffic to be fingerprinted are counted.
- Private IPs in VPN overlays are treated the same as LAN hosts.

Saved subnets are global across all networks and can be edited or deleted at any
time. Each saved subnet row has a **diagram** button to open the Subnet Diagram
modal, which filters the topology graph to show only nodes within that CIDR.

Per-Snapshot Subnet Overrides
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Individual snapshots can carry their own subnet list that **shadows** the global
definitions for that snapshot's change detection and IP grouping. Snapshots
without overrides fall back to the global config unchanged.

To set overrides for a snapshot:

1. Open the snapshot via the Capture Timeline.
2. Open **Settings**; the **Subnets** section is in the drawer.
3. If no overrides exist, click **Customize for this snapshot** — the current
   global definitions are pre-populated as *Inherited* rows.
4. Add, edit, or remove rows. Inherited rows carry a grey *Inherited* badge;
   rows you add carry no badge.
5. Click **Save subnet overrides**.

To revert a snapshot to global definitions, click **Reset to global** — this
clears all overrides for that snapshot.

Overrides can also be set at upload time: in the **Add PCAP Snapshot** dialog,
expand the **Subnet Overrides (optional)** section before clicking upload.

**When to use per-snapshot overrides:**

- A capture was taken on a network segment with a different CIDR structure than
  the rest of the dataset.
- During incident investigation you want to scope subnet labels to the specific
  segments involved (e.g. ``10.0.3.0/24 — Floor 3 OT Devices``) without
  changing the global definitions used by every other snapshot.
- A one-off capture contains traffic from a third-party network that should not
  influence the global subnet inventory.

Node Role Annotation
--------------------

Any IP address or MAC device can be annotated with a **role label** — a short
human-readable name describing what the entity is (e.g. "Water Pump PLC",
"SCADA Historian", "Edge Router").

Roles are **per-snapshot**: each snapshot carries its own classification for an
entity, so the label is always tied to the pcap it was observed in. Open an
entity's detail modal (from a drift panel or a snapshot's network diagram). The
top **Role** card is a read-only *present-day* summary — an entity's present-day
identity is simply its role in the latest snapshot, and that is what the drift
panels and the AI story use. To set or change a role, use the **Snapshot History**
table below it: each row has an **Edit** (✎) action that opens a per-snapshot
editor with a label, description, and **Suggest with AI** (which reads that
snapshot's own traffic).

.. important::
   **Editing a snapshot's role applies from that snapshot forward.** It labels
   that snapshot and **carries forward** to later snapshots (shown with a small
   *carried* tag); **earlier snapshots are not changed**. So to label the whole
   timeline, edit the **first** snapshot the entity appears in; editing only the
   latest snapshot labels just that one. A label that was carried forward is
   overridden the moment you edit a later snapshot directly.

A label saved by an analyst carries a **Manual label** badge. This records *what
the host is* — its identity. It is not a guarantee about future behaviour: as new
snapshots arrive the Monitor carries the label forward and flags it if the node
drifts (see `Label Staleness Detection`_). Keep time-bounded behavioural
observations in **Entity Notes** rather than in the label itself.

Label Staleness Detection
~~~~~~~~~~~~~~~~~~~~~~~~~~~

A confirmed label can silently become wrong as the network evolves — a host
labelled "Printer" months ago may now run new services or talk to external IPs it
never contacted before, and an analyst scanning the diagram sees only the
reassuring old label. Label staleness detection guards against this by carrying
labels forward and re-validating them as the network evolves.

**How it works**

1. Confirming a label captures a **baseline** of the node's key properties in
   that snapshot's file: MAC address, device type, dominant protocols, and
   external organisations contacted.
2. The label is carried forward onto every later snapshot and each is validated
   against the baseline. If the MAC changed, a new dominant protocol appeared, or
   a new external organisation was contacted, the carried label is flagged
   **stale** (and a **LABEL_STALE** change event is raised — see `Signal 5 — Label
   Staleness`_). This happens both when a new snapshot is **added** and the moment
   you **label an existing snapshot** (the label propagates down the chain
   immediately) — there is no manual re-check.

**In the UI**

A stale label shows an amber **Stale** badge on its role card with a tooltip
explaining what changed, for example: *"Label may be stale — since the previous
snapshot: new protocol (TELNET)."* Two actions are offered:

- **Update label** — opens the editor so you can correct the label; saving
  re-baselines from the current snapshot.
- **Dismiss — label is still correct** — clears the warning and accepts the
  current snapshot's properties as the new baseline, so only *further* drift
  re-triggers it.

Entity Notes
~~~~~~~~~~~~

The **Notes** tab in any Entity Detail modal lets you write free-text notes
about a device, IP address, protocol, or application. Notes persist globally and
are included in the context sent to the LLM when the AI writes the network story.

External Events
---------------

The **External Events** panel records real-world events alongside the network
timeline — maintenance windows, firmware upgrades, shift changes, or any other
operational context that could explain observed network changes.

Each event has:

- **Event time** — when the real-world event occurred (not when it was logged)
- **Title** — short description
- **Description** — optional longer explanation

External events are sent to the LLM as part of the story's prompt,
enabling it to correlate network changes with known operational activity (e.g.
"New MAC appeared at 14:02 — a firmware upgrade was logged at 13:55").

Analyst Annotations
-------------------

The **Analyst Annotations** panel stores free-text notes about the network as a
whole. Unlike snapshot context (which is scoped to one capture) or entity notes
(scoped to one device/IP), annotations are global to the network and persist
across stories.

The 10 most recent annotations are included in every story's prompt
under a "Prior Analyst Annotations" section, giving the LLM continuity across
sessions.

Story
-----

The **Story** tab is Analysis mode's Story for a network: the AI's account of how
the network changed across the captures you pick, in the same layout (headline,
parts, highlights, timeline, the investigation). Pick the captures with the
slider: the whole timeline is the default; one capture covers what that
capture's changes mean (a capture's **Story of this capture** opens it there).
Each range keeps its own latest story; **Regenerate** writes a new one. When a
capture is added inside a range after its story was written, the tab says so.

It is written from the change events that came in with the range's captures
(those into its first capture compare it with the one before), the external
events in its time span, the range's last capture's roles, snapshot context and
notes, entity notes and analyst annotations. The story adds what an Analysis
story doesn't have: **Your external events and the changes they explain**, each
recorded event linked to the change it accounts for.

Overview shows the latest story's headline and summary, with a link to the tab.

How it investigates
~~~~~~~~~~~~~~~~~~~

Before writing, the model investigates the range. It forms two to four hypotheses
about the changes that matter, then tests them with read-only lookups held to the
range, letting each result decide its next look:

- **Changes**: the range's change events, by type, severity, device or snapshot.
- **Snapshots**: the range's captures in order, with their changes and security signals.
- **Devices**: the network's devices across all snapshots (a device's history is what
  shows it's new), by MAC, with their addresses over time and irregularities.
- **Look inside a snapshot**: one of the capture tools (a host, its conversations, IDS
  alerts, files transferred, DNS, who held an address, findings, websites, credentials
  without their secrets) run on one of the range's captures, to see what a device
  actually did around a change.

The story shows each hypothesis as **Supported**, **Ruled out** or **Open**, with its
evidence, and the lookups made. The limits are the Analysis story's
(``tracepcap.story.agent.*``, see :doc:`story-mode`). A model whose server doesn't
support tool calling writes the story in one call. There's no chat on a network yet:
the Analysis story's *Ask about this section* buttons aren't shown here.

Options
~~~~~~~

**Options** (beside **Write the story**) sets who it's written for:

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Audience
     - Description
   * - *Technical* (default)
     - MACs, IPs, protocol names verbatim. For active investigators.
   * - *Executive*
     - Plain English, business impact language, no jargon. For management briefings.
   * - *OT / ICS*
     - Framed around operational and industrial impact — PLCs, HMIs, Purdue model zones.

and what it emphasises:

.. list-table::
   :header-rows: 1
   :widths: 15 85

   * - Focus
     - Description
   * - *Security* (default)
     - Suspicious patterns, ARP spoofing indicators, lateral movement leads.
   * - *Operational*
     - Expected vs unexpected changes from a network operations perspective.
   * - *Compliance*
     - Deviations from baseline definitions; reviewed vs unreviewed events.

The story's line above its headline says which it was written with.

.. tip::
   For a richer story:

   1. Assign role labels to key devices and IP addresses first.
   2. Log external events with accurate timestamps before generating.
   3. Add analyst annotations with any context the LLM may not be able to infer
      (e.g. "This network is an OT environment — 192.168.10.x is the OT segment").
   4. Write snapshot context notes for any capture taken during a known event.

The older **Network Insights** card and per-capture **Insights** tab were replaced by
the Story tab. Their API endpoints stay, for API clients (below).

Network Diagram Overlay
-----------------------

The **Map** tab of the capture picked in the Timeline renders the topology graph
for that capture. Change events are overlaid as coloured
highlights:

- Red nodes — CRITICAL events
- Yellow/orange nodes — WARNING events
- Green nodes — INFO events

Pick a capture in the Timeline's list, or use ‹ › or the ← → arrow keys, to step
through the captures. Nodes
involved in change events are labelled with the event type (e.g. "Potential ARP
spoof", "New device"). Click a highlighted node to open its details.

Polling / Auto-Refresh
----------------------

The Monitor networks page refreshes itself every 30 seconds and shows when it
last did. A network's page shows when it last fetched data and has a
**refresh** button in its top bar. Its polling frequency is under
**Settings › Refresh**:

  - 10 seconds
  - 30 seconds
  - 1 minute
  - 5 minutes
  - Manual (no polling)

The polling runs in the browser — no server-side push is involved.

REST API Reference
------------------

All monitor endpoints are prefixed with ``/api/v1/monitor``.

Networks
~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 10 35 55

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/monitor/networks``
     - List all networks.
   * - ``GET``
     - ``/api/v1/monitor/networks/{networkId}``
     - Get a single network by ID.
   * - ``POST``
     - ``/api/v1/monitor/networks``
     - Create a network. Body: ``{ "name": "string", "description": "string" }``.
   * - ``DELETE``
     - ``/api/v1/monitor/networks/{networkId}``
     - Delete a network and all its snapshots and events.

Snapshots
~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 10 55 35

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/monitor/networks/{networkId}/snapshots``
     - List snapshots ordered by capture time.
   * - ``POST``
     - ``/api/v1/monitor/networks/{networkId}/snapshots``
     - Add a snapshot. Body: ``{ "fileId": "uuid", "subnetOverrides": [...]? }``. ``subnetOverrides`` is optional; omit or pass ``null`` to use global definitions. Triggers change detection automatically.
   * - ``PATCH``
     - ``/api/v1/monitor/networks/{networkId}/snapshots/{snapshotId}``
     - Update snapshot context, notes, or subnet overrides. Body: ``{ "context": "string?", "notes": "string?", "subnetOverrides": [{ "cidr": "string", "label": "string?", "description": "string?", "inherited": boolean }]? }``. ``subnetOverrides: null`` leaves overrides unchanged; ``[]`` clears all (reverts to global); a non-empty list replaces the existing overrides.
   * - ``DELETE``
     - ``/api/v1/monitor/networks/{networkId}/snapshots/{snapshotId}``
     - Remove a snapshot and re-run change detection for affected pairs.
   * - ``PUT``
     - ``/api/v1/monitor/networks/{networkId}/snapshots/{snapshotId}/start-time``
     - Set a snapshot's start time by hand. Body: ``{ "startTime": "ISO-8601 instant" }``. Re-orders the network's snapshots and, if any moved, re-runs change detection along the chain. The snapshot then reports ``startTimeOverridden: true`` and its own ``capturedStartTime``.
   * - ``DELETE``
     - ``/api/v1/monitor/networks/{networkId}/snapshots/{snapshotId}/start-time``
     - Go back to the snapshot's own start time.

Change Events
~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 10 55 35

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/monitor/networks/{networkId}/changes``
     - List change events. Optional query params: ``changeType``, ``severity``, and ``from`` / ``to`` (ISO-8601 instants) to keep the changes of snapshots starting in that window.
   * - ``PATCH``
     - ``/api/v1/monitor/networks/{networkId}/changes/{eventId}``
     - Update an event. Body: ``{ "reviewed": boolean, "notes": "string" }`` (both optional).

Baseline Definitions
~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 10 55 35

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/monitor/networks/{networkId}/baseline/definitions``
     - List all baseline definitions for a network.
   * - ``POST``
     - ``/api/v1/monitor/networks/{networkId}/baseline/definitions``
     - Create a definition. Body: ``{ "entryType": "DEVICE|IP_MAC_BINDING|GATEWAY|PROTOCOL|APP|VPN_FINGERPRINT", "entityKey": "string", "entityValue": "string?", "notes": "string?" }``.
   * - ``DELETE``
     - ``/api/v1/monitor/networks/{networkId}/baseline/definitions/{definitionId}``
     - Delete a baseline definition.

Subnet Definitions
~~~~~~~~~~~~~~~~~~

Subnets are global (not per-network). All endpoints are prefixed with ``/api/v1/subnets``.

.. list-table::
   :header-rows: 1
   :widths: 10 45 45

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/subnets``
     - List all saved subnets, ordered by CIDR.
   * - ``POST``
     - ``/api/v1/subnets``
     - Create or update a subnet by CIDR. Body: ``{ "cidr": "string", "label": "string?", "description": "string?", "confirmed": boolean }``. Sets ``source = MANUAL``.
   * - ``POST``
     - ``/api/v1/subnets/detected``
     - Save an auto-detected subnet candidate. Same body; sets ``source = AUTO``.
   * - ``DELETE``
     - ``/api/v1/subnets/{id}``
     - Delete a subnet definition by ID.
   * - ``GET``
     - ``/api/v1/subnets/detect?fileId={fileId}``
     - Infer subnet candidates from a single PCAP. Returns candidates without persisting.
   * - ``GET``
     - ``/api/v1/subnets/detect/network?networkId={networkId}``
     - Infer subnet candidates across all snapshots in a network, with consistency scores.

Node Roles
~~~~~~~~~~

Node roles are global. All endpoints are prefixed with ``/api/v1/node-roles``.

.. list-table::
   :header-rows: 1
   :widths: 10 55 35

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/node-roles?entityType={type}&entityKey={key}``
     - Get the role for a specific entity. Returns 204 if none exists.
   * - ``PUT``
     - ``/api/v1/node-roles``
     - Create or update a role. Body: ``{ "entityType": "IP|DEVICE", "entityKey": "string", "roleLabel": "string?", "roleDescription": "string?", "confirmedByHuman": boolean }``.
   * - ``DELETE``
     - ``/api/v1/node-roles?entityType={type}&entityKey={key}``
     - Delete a role.
   * - ``POST``
     - ``/api/v1/node-roles/suggest?entityType={type}&entityKey={key}&fileId={fileId}``
     - Ask the LLM to suggest a role based on traffic signals. Returns an unconfirmed suggestion.

External Events
~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 10 55 35

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/monitor/networks/{networkId}/external-events``
     - List all external events for a network, ordered by event time descending.
   * - ``POST``
     - ``/api/v1/monitor/networks/{networkId}/external-events``
     - Create an event. Body: ``{ "eventTime": "ISO-8601", "title": "string", "description": "string?" }``.
   * - ``DELETE``
     - ``/api/v1/monitor/networks/{networkId}/external-events/{eventId}``
     - Delete an external event.

Analyst Annotations
~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 10 55 35

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/monitor/networks/{networkId}/annotations``
     - List annotations, newest first.
   * - ``POST``
     - ``/api/v1/monitor/networks/{networkId}/annotations``
     - Create an annotation. Body: ``{ "body": "string", "snapshotId": "uuid?" }``.
   * - ``PATCH``
     - ``/api/v1/monitor/networks/{networkId}/annotations/{annotationId}``
     - Update annotation body. Body: ``{ "body": "string" }``.
   * - ``DELETE``
     - ``/api/v1/monitor/networks/{networkId}/annotations/{annotationId}``
     - Delete an annotation.

Network Story
~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 10 55 35

   * - Method
     - Path
     - Description
   * - ``POST``
     - ``/api/v1/monitor/networks/{networkId}/story-jobs``
     - Write the story over a range, in the background (an AI job; check it at ``/ai-jobs/{id}``). Body: ``{ "fromSnapshotId", "toSnapshotId", "audience", "focus" }``, all optional; no range is the whole timeline. A bad range is 400.
   * - ``GET``
     - ``/api/v1/monitor/networks/{networkId}/stories/latest``
     - The latest story over exactly ``?fromSnapshotId=&toSnapshotId=``, or the network's latest without them. 204 if none.

Network Insights (legacy)
~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 10 55 35

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/monitor/networks/{networkId}/insights/latest``
     - Get the most recently generated insight. Returns 204 if none exists.
   * - ``POST``
     - ``/api/v1/monitor/networks/{networkId}/insights/generate``
     - Generate a new insight. Body: ``{ "audience": "TECHNICAL|EXECUTIVE|OT", "focus": "SECURITY|OPERATIONAL|COMPLIANCE" }`` (both optional; defaults to TECHNICAL / SECURITY).

Per-Snapshot Insights (legacy)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

.. list-table::
   :header-rows: 1
   :widths: 10 65 25

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/monitor/networks/{networkId}/snapshots/{snapshotId}/insights/latest``
     - Get the latest insight for a snapshot. Returns 204 if none exists.
   * - ``POST``
     - ``/api/v1/monitor/networks/{networkId}/snapshots/{snapshotId}/insights/generate``
     - Generate a snapshot-scoped insight. Same body as network insights.

Entity Notes
~~~~~~~~~~~~

Entity notes are global (not per-network). All endpoints are prefixed with ``/api/v1/entity-notes``.

.. list-table::
   :header-rows: 1
   :widths: 10 55 35

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/entity-notes?entityType={type}&entityKey={key}``
     - Get the note for a specific entity. Returns 204 if none exists.
   * - ``PUT``
     - ``/api/v1/entity-notes``
     - Create or update a note. Body: ``{ "entityType": "IP|DEVICE|PROTOCOL|APPLICATION", "entityKey": "string", "note": "string" }``.
   * - ``DELETE``
     - ``/api/v1/entity-notes?entityType={type}&entityKey={key}``
     - Delete a note.

Private IP Overrides
~~~~~~~~~~~~~~~~~~~~

Overrides are global (not per-network). All endpoints are prefixed with
``/api/v1/custom-private-ranges``.

.. list-table::
   :header-rows: 1
   :widths: 10 45 45

   * - Method
     - Path
     - Description
   * - ``GET``
     - ``/api/v1/custom-private-ranges``
     - List all private IP overrides.
   * - ``POST``
     - ``/api/v1/custom-private-ranges``
     - Create an override. Body: ``{ "cidr": "string", "label": "string?" }``.
       A bare IP (e.g. ``"203.0.113.42"``) is automatically normalised to
       ``/32`` (or ``/128`` for IPv6). Returns 400 if the CIDR is invalid or
       already exists.
   * - ``DELETE``
     - ``/api/v1/custom-private-ranges/{id}``
     - Delete an override by ID.
