Network Visualization
=====================

The Network Visualization tab renders an interactive topology graph of all
hosts and flows extracted from the PCAP file.

The time axis above the graph picks a window of the capture to show; see
:doc:`network-time-axis`.

How the Graph Is Constructed
-----------------------------

The graph is derived entirely from the conversations stored in the database
after analysis. No additional network probing or external lookups are performed
at graph render time.

Node Construction
~~~~~~~~~~~~~~~~~

Each unique IP address that appears as either ``srcIp`` or ``dstIp`` in any
conversation becomes a **node**. For non-IP Layer-2 traffic (ARP, STP, LLDP,
CDP, etc.), the node identifier is:

- For ARP frames: the IP address embedded in the ARP payload
  (``arp.src.proto_ipv4`` / ``arp.dst.proto_ipv4``).
- For other pure Layer-2 frames: the Ethernet MAC address (``eth.src`` /
  ``eth.dst``), because there is no IP address to use.

A single PCAP can therefore contain both IP nodes and MAC-address nodes if it
captures a mix of Layer-3 and Layer-2 traffic.

Edge Construction
~~~~~~~~~~~~~~~~~

Each unique conversation (5-tuple after direction-normalization — see
:doc:`conversations`) becomes an **edge** between its two endpoint nodes. If
two IPs have multiple conversations (e.g. TCP on port 443 and TCP on port 80),
they produce multiple edges — one per conversation row.

Edge thickness is fixed: **1.5 px** for edges in a single capture, or **2.5 px**
for edges that appear in both captures when using the Compare view. Edge width
does not vary with traffic volume — volume is carried by color instead, when the
**Edges** control is set to By volume (see below).

Edge Color Modes
~~~~~~~~~~~~~~~~

The **Edges** control above the diagram switches what edge color means, or
turns the edges off:

- **By transport** (default) — each edge takes its base protocol's color
  (TCP, UDP, ICMP…).
- **By application** — each edge takes the color of the deepest protocol or
  application identified on it (HTTPS, DNS, QUIC…).
- **By volume** — each edge is shaded by its ``totalBytes`` on the
  :ref:`shared volume color scale <shared-volume-scale>`, the same scale the
  node-to-node heatmap uses. A gradient legend appears beside the control.
- **Hidden** — no edges, so a dense map shows just its devices and groups.
  Hovering a device still draws its own connections; the traffic dots go with
  the edges.

These are alternatives rather than layers. Color is a single channel, and
encoding two meanings in it at once would make neither readable — so only one is
active at a time, and whichever is active is accompanied by its legend.

Switching modes repaints the edges in place; it does not re-run the layout, so
node positions are preserved.

The control is available in both the analysis-mode diagram and the monitor-mode
snapshot diagram, which share the same underlying graph component.

How Many Hosts
--------------

The diagram draws every host in the capture. Tens of thousands render in a
second or two; past about 10,000 the map pans less smoothly, and a map that
size is read by filtering anyway. For a big capture, the line above the
diagram offers the top 1,000, 5,000 or 10,000 most significant hosts, ranked by
traffic, risk signals and how connected they are, to declutter; **All** is the
default. Captures with 1,000 hosts or fewer don't show the menu.

Every conversation is loaded, however many there are: the diagram fetches them
a page at a time rather than stopping at the first page.

Traffic Card
------------

Above the diagram, the **Traffic** card shows the diagram's totals (addresses,
connections, packets, bytes) and how many are shown after filters. It counts
addresses, one per node; the map's boxes count devices, so a router serving three
networks is three addresses but one device (see :doc:`network-map`). It has two
tabs, both collapsed until you open one; the open tab is remembered:

- **Busiest pairs**: the eight host pairs carrying the most bytes, both
  directions together, with their apps and a bar each. Click a pair to
  highlight it in the diagram.
- **Matrix**: the node-to-node volume heatmap, below. The corner button shows
  it full screen.

Node-to-Node Volume Heatmap
~~~~~~~~~~~~~~~~~~~~~~~~~~~

The **Matrix** tab renders a src×dst matrix of
the displayed hosts, each cell shaded by the volume between that pair on the
:ref:`shared volume color scale <shared-volume-scale>`. The diagram answers
*who talks to whom*; the matrix answers *how much*, which a force-directed
layout cannot show — a hairball is the wrong shape for "which pair is loudest".

Key properties:

- **Same data as the diagram.** The matrix is aggregated from exactly the
  filtered edges the diagram is rendering, so filtering the diagram re-fits the
  matrix too. Note the two aggregate at different levels: a cell is the total
  across every conversation between a pair, whereas the diagram draws one edge
  per protocol/app. For a single-protocol pair a cell and its edge are the same
  number; for a multi-protocol pair the cell is the sum of its edges. Each view
  normalizes against its own maximum, so compare within a view.
- **Busiest-first ordering.** Rows and columns are sorted by total volume, so
  the dark cells cluster toward the top-left and the shape of the matrix itself
  carries information.
- **Renders every host.** The grid is drawn to a ``<canvas>``, not a table, so it
  is not limited the way a DOM grid would be — a 500-host capture is 250,000
  cells, which as DOM nodes would freeze the tab. Because the matrix is *sparse*,
  only pairs that actually exchanged traffic are drawn, so cost scales with the
  number of conversations rather than with N². A sanity cap of 1000 hosts applies;
  beyond that a cell is under a pixel. Any hosts dropped by that cap are the
  *quietest*, since the axes are ordered by volume.
- **Fits, then zooms.** Cell size is fitted to the panel width (2–22px). At high
  host counts the matrix becomes a dense overview texture where block structure
  and hotspots are the signal, and axis labels drop out below 9px per cell. The
  zoom control trades that overview for an inspectable grid that scrolls, and
  fullscreen gives the fitted view more room — 100 hosts fit with labels at
  17px per cell in fullscreen, versus 10px in the inline panel.
- **Cross-filtering.** Clicking a cell highlights that pair in the diagram;
  selecting a node in the diagram emphasizes its row and column in the matrix.
- **Axis labels are IP addresses**, shown when cells are at least 9px, and
  clicking one opens that host's details panel. IPs are used rather than identity
  or device-type labels because those are not unique — two hosts can carry the
  same one, which on a matrix axis would leave two rows that cannot be told
  apart. Hosts with no IP (L2-only nodes) fall back to their MAC. Hovering a
  cell shows the fuller identity of both endpoints — hostname and adjudicated
  identity where known — in the readout beneath the grid.

The panel appears in two places, with the same canvas rendering, zoom and
fullscreen in both:

- the **Network Topology Diagram** tab in analysis mode
  (``/analysis/<fileId>/network-diagram``), below the diagram;
- the **Network Diagram** tab of the snapshot dialog in monitor mode, reached
  from **Capture Timeline** on a network's detail page.

The one difference is where fullscreen stacks: from the snapshot dialog it must
sit *above* the modal containing it, so it uses its own overlay rather than the
shared card treatment. In the dialog the panel is collapsed by default, since
that view is already dense and the diagram is the primary subject.

.. note::

   Cells are directed (row = source, column = destination), but each
   conversation's ``totalBytes`` covers **both** directions of that exchange. A
   cell therefore reads as "volume of the exchanges this host initiated", not
   "bytes this host sent". Separating the two requires per-direction counters,
   which are not yet captured.

Node Attributes and Their Sources
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Each node's visual appearance and detail-panel data come from the following
sources:

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Attribute
     - Source
   * - **IP address**
     - ``srcIp`` or ``dstIp`` field from the conversation table.
   * - **MAC address**
     - The first-seen ``eth.src`` (Ethernet source MAC) for that IP, recorded
       during the tshark parsing pass. Only populated if the host is
       Layer-2-adjacent to the capture point; MAC addresses are not visible
       for hosts on the other side of a router.
   * - **Vendor**
     - The MAC address OUI prefix (first 3 octets) resolved against the bundled
       Wireshark ``manuf`` database. Shown in the node details dialog. Not
       available if the MAC address is absent, locally-administered
       (randomised), or belongs to a virtual adapter.
   * - **Node colour and icon**
     - Node colour and icon are derived from two classification signals.
       **Specific service nodes** (DNS server, web server, SSH server, etc.)
       always use their service colour. **Generic nodes** (``client`` /
       ``unknown``) use the hardware device classification colour instead
       (IoT = pink, Mobile = violet, Laptop/Desktop = blue, Server = emerald,
       Router = orange). The legend in the graph reflects exactly which colours
       are present in the current view. Click a legend entry to highlight it: a
       node type picks out those devices and their conversations, an edge colour
       picks out those conversations and the devices at both ends; everything
       else fades. Click the entry again to clear it. See the *Classification*
       section below for how each signal is derived.
   * - **Country flag**
     - Shown on external (non-RFC-1918) IP nodes only. Sourced from ipinfo.io
       (online) or the bundled DB-IP Lite MMDB (offline fallback). RFC-1918,
       loopback, and link-local addresses are marked "Private" and display no
       flag.
   * - **Risk indicator**
     - A warning badge appears if any conversation involving this node has one
       or more nDPI risk flags (e.g. ``TLS Self Signed Certificate``,
       ``Suspicious Entropy``) or a Suricata alert of severity 1 or 2 (see
       :doc:`ids-threat-detection`).
   * - **ASN**
     - Autonomous System number and organisation name, from ipinfo.io when
       opted in, or offline from the bundled DB-IP ASN Lite database.

Technology
----------

The graph is rendered with **Sigma.js** (WebGL) using **graphology** as the
underlying graph model. No external tile servers or map services are used — the
topology is a pure data-driven graph rendered in the browser.

Three layouts are available:

- **Circular** — devices around a ring, followed by a de-overlapping pass.
- **Hierarchical** — dagre's layered drawing, the **Sugiyama method**: nodes are
  ranked into horizontal layers by longest-path analysis, edge crossings between
  layers are minimised, and disconnected clusters are packed side by side. When
  one host talks to hundreds, the layers are spread apart so the drawing is never
  wider than 3:1. The layout runs in a background worker, so a large graph shows a
  spinner rather than freezing the page. This layout makes
  client → server traffic flow and parent/child relationships immediately
  visible.
- **Network map** (default) — devices in nested boxes: network, subnet, device
  type; the internet by domain. See :doc:`network-map`.

Grouping Modes
--------------

The visualization supports several grouping modes that cluster nodes together:

- **Individual IP** (default) — one node per IP address.
- **ASN** — nodes sharing the same Autonomous System are grouped into a cluster
  node. The ASN comes from ipinfo.io when opted in, or offline from the bundled
  DB-IP ASN Lite database.
- **Country** — nodes grouped by country code from the geo lookup.
- **City** — nodes grouped by city from the geo lookup.
- **Device type** — nodes grouped by predicted device class.
- **Custom network label** — user-defined CIDR labels (configured separately)
  group IPs that fall within each CIDR range.

Filter Panel
------------

The filter panel (left sidebar) lets you narrow the graph by:

- Source / destination IP
- Port
- Device type
- Protocol
- Application (nDPI)
- Risk level
- Custom signature match
- Country

Filters are applied interactively — the graph updates without reloading.

Ghost / Phantom Node Filters
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Some nodes appear in the graph only because a host *probed* them — the address
never actually sent traffic back. These **ghost** (phantom) nodes are detected
at graph-build time and flagged so you can hide them and focus on hosts that are
genuinely present. Four flag types are detected:

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Flag
     - Meaning
   * - **No response**
     - The node only ever appeared as a destination — all traffic was
       unidirectional toward it, with nothing coming back
       (``flowRisks: ["unidirectional_traffic"]``).
   * - **ARP no-reply**
     - The host was ARP-requested but never replied — a classic ARP-scan
       artifact where the target IP is unused.
   * - **ICMP unreachable**
     - An ICMP *destination unreachable* was observed for the node.
   * - **TTL exceeded**
     - An ICMP *time-to-live exceeded* was observed (e.g. a traceroute hop, not
       a real conversation endpoint).

The **Ghost Node Filters** section in the control panel only shows the flag
types actually present in the current capture. Each is a pill that toggles a
**hide** filter — selecting it removes nodes carrying that flag from the graph.
A ghost-flag banner in the node details dialog explains why a node was flagged.
The active ghost filters are also honoured when exporting the topology to a PDF
report.

Click a node to open its **details dialog**. It has two halves.

**On the left, what the host is.** Its name and device type, with whether that
type is *confirmed*, *not confirmed* or *the signals disagree*. Under it are the
facts that identify it: address, MAC, maker, where the name came from, the
signed-in Windows user and the TTL. Then come the **Role** (the analyst-assigned
name, e.g. *Finance DB*) and **Show its conversations**, which opens the
Conversations page filtered to this host.

While the type is a machine guess, a **Confirm what it is** box lists the top
candidates with their scores. Click one to confirm it. This sets the same human
override as *I disagree*. **Other…** opens the Identity evidence tab to pick
any other type.

**On the right, the detail in tabs:**

- **Traffic**:
  - packets sent and received, total bytes (out and in) and the peer count;
  - the protocols seen;
  - a **Peers** table, biggest first. Each peer's bar shows its traffic
    against the busiest peer. Click an address to inspect that host, or the
    arrow to open the conversations between the two.
  - Phantom-node and device-move notes also appear here.
- **Identity evidence**: the adjudicated **Identity** verdict, the devices that
  held this address, and the **Evidence weighed** (see below).
- **History**: this host across other captures.
- **Notes**: a free-text note on the host.
- A tab per service the host was seen serving (e.g. **DNS**), with its log.

On a narrow screen the two halves stack, with the identity card on top.

Identity & Evidence (facts → votes → verdict)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

Host classification follows a **facts → votes → verdict** model. The browser
never classifies; it renders the backend's adjudication (see
:doc:`../architecture/adjudication-explainability`).

**Identity (the verdict)** — one adjudicated answer per host, with:

- The winning device type (e.g. ``Mobile``, ``Router``, ``Web Server``), its
  **confidence** (computed from the score margin between winner and runner-up:
  ``min(100, round(margin × 100 / 60))``), and a **⚠ contested** marker when
  the margin is too small to assert a winner.
- **Why** — every candidate type with its score and the human-readable reasons
  that voted for it (e.g. ``Mobile app "WhatsApp" → +20`` toward ``MOBILE``).
  One fact can support several candidates.
- **I disagree** — a first-class human override that sets the verdict.
- **Add evidence** — an analyst-contributed weighted signal that re-enters the
  vote (it informs, it does not override).

**Evidence weighed (the facts)** — three read-only rows listing what was
*measured*, with no scores and no per-axis conclusion (conclusions belong to
Identity alone):

- **Hardware** — the physical fingerprint: MAC OUI manufacturer and observed
  TTL.
- **Ports / Service** — what the host does on the wire: a confirmed service
  role (DNS/Web/API, detected from its actual responses), or the application
  nDPI identified in its traffic when no service was detected.
- **Behaviour** — measured connection direction (who sent the TCP SYN, #496):
  how many connections the host opened vs. answered. Flows with no measured
  initiator (UDP, mid-stream captures) count toward neither — unknown is
  reported as "Nothing observed", never guessed.

When the observed service evidence contradicts the Identity verdict (e.g. a
host that demonstrably served HTTP while the verdict says IoT endpoint), an
**Evidence conflicts** banner flags it for analyst review.

Node colour in the graph follows the adjudicated identity: service verdicts
(dns-server, web-server, …) use their service colour; generic endpoints show
the device-type colour, making hardware diversity visible without a separate
filter.

Service-Role Detection
~~~~~~~~~~~~~~~~~~~~~~~

Beyond the port/protocol heuristics above, TracePcap runs dedicated
**service-role extractors** during analysis that inspect what a host actually
*serves* and classify it authoritatively. These drive distinct device types,
node colours, and icons in the topology, and add a service-specific detail tab
to the node modal:

- **DNS server** (``DNS_SERVER``) — a host that answers DNS queries. Detected by
  ``DnsServerSignal`` from observed DNS responses.
- **Web server** (``WEB_SERVER``) — serves cleartext HTTP, or is HTTPS-only
  (detected from a TLS ServerHello).
- **API server** (``API_SERVER``) — a web server whose responses look like an
  API (JSON content, REST verbs, or ``/api`` paths). An ``API_SERVER`` is a
  specialisation of the web role and reuses the same **HTTP tab** described
  below — there is no separate API tab.

Service Role Detail Tabs
~~~~~~~~~~~~~~~~~~~~~~~~~

When a node is classified into a service role, its detail modal gains an extra
tab populated from a read-only analysis pass:

**DNS tab** — a per-host **DNS query log**: the domains the server answered,
record type, and response counts, aggregated per ``(server, domain, type)``.
Servers with abnormally high NXDOMAIN rates are flagged (a signal for DNS
tunnelling or misconfigured clients). Each row links to the source DNS response
packet.

**HTTP tab** — a per-host **HTTP endpoint log** recovered by correlating
cleartext HTTP requests to responses per TCP stream (method + path), with
status-class counts and content type per endpoint. An info block above the
table shows the ``Server`` header software, observed content types, and — for
HTTPS hosts — **TLS details** reconstructed from existing conversation
enrichment (SNI names, certificate subject/issuer, JA3S). Each endpoint row
links to its source packet.

.. note::
   Endpoint recovery is cleartext HTTP/1.x only — HTTPS payloads are encrypted,
   so HTTPS-only hosts surface TLS metadata but no endpoint table.

Node Label Customization
------------------------

You can control what text is **tagged onto each node** in the topology graph.
Open the **Node Label** settings to choose which fields render as label lines
beneath a node — the analyst-assigned **role** (e.g. *Finance DB*; confirmed
labels only, shown by default), IP address, hostname (auto-tagged from the TLS
SNI / ClientHello), MAC address, vendor, or device type. A live preview shows
the chosen layout, and the configuration applies to every node in the graph.

Hostnames are tagged passively: when a client's name is observed in traffic it
is attached to the node and available as a label field, with no active probing.

Layout Controls
---------------

- **Circular** — switch to the circular layout.
- **Hierarchical** — switch to the layered (Sugiyama) layout, top-down.
- **Network map** — switch to the grouped network map (:doc:`network-map`), the
  layout the page opens in.
- **Reset positions** — put dragged nodes back where the layout placed them;
  shown once a node has been dragged (circular and hierarchical; in the network
  map a dragged device moves between groups instead, see :doc:`network-map`).
- **Fit view** — reset the camera to fit all nodes in the viewport. It isn't
  fullscreen: that's the button at the right of the graph card's header. Pressing
  Fit view twice more with the graph already fitted points that button out with
  a short hint.
- **Filters** — open the filter panel (also accessible in fullscreen mode).

Export
------

The grouped map goes into the PDF report, as left or for the whole capture (see
:doc:`report-export`). The **download** button in the
graph card's header saves the network map as a draw.io diagram to finish by hand
(see :doc:`network-map`).
