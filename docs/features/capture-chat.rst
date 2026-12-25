Ask About a Capture (Chat and Tools)
====================================

On a capture's **Story** tab, the round button at the bottom right opens **Ask about this
capture**, which answers questions in plain English. *Ask about this section*, beside each part of
the story, opens it with that part quoted. The
LLM looks things up with **tools** before it answers, and every answer shows the tools it used.
It also writes Wireshark display filters, checked against the capture, which is what the old
Filter Generator tab did.

The chat needs a configured LLM (see :doc:`../configuration/llm-setup`). It works as soon as a
capture is analysed; a written story (see :doc:`story-mode`) gives it more to go on.

Asking
------

Type a question and press **Enter**. Examples:

- *What's critical in this capture?*
- *What is 192.168.110.9, and who does it talk to?*
- *Which device had 10.20.20.51 at 17:25?*
- *A filter for the beacon traffic.*

While it works, the answer shows each tool as it runs (*Looking things up…*). When it is done,
**Used 3 tools · 6 s** above the answer opens the list: each tool, what it was asked, and a line on
what came back. Suggested follow-up questions appear as chips above the question box.

A filter comes back as a card, already checked against this capture: **Valid · 50 packets match**,
**Copy**, and **Show packets**, which opens the matching packets in a side drawer.

The Tools
---------

**Tools · 11** in the chat's header lists them. All are read-only, and all work only on the capture
you are looking at: the capture is fixed by the server, never chosen by the model.

.. list-table::
   :header-rows: 1
   :widths: 25 75

   * - Tool
     - What it looks up
   * - **Findings**
     - The capture's deterministic findings (beacons, fan-out, long sessions, risk flags), by
       severity, type or host.
   * - **Conversations**
     - Flows by host, port, protocol, application or nDPI flag, busiest first.
   * - **Count and group**
     - Exact totals over every record of the capture, grouped and sorted: conversations, DNS
       lookups, web requests, user agents or IDS alerts, grouped by up to three fields (an
       address, a port, a name…) and counted, summed or counted distinct, with conditions. The
       other tools return samples, so a "most" or "how many" comes from this one. It replaces the
       Hunt tab: ask the chat "top talkers to port 443 by bytes".
   * - **Traffic over time**
     - Packets and bytes over the capture, for all of it or one host.
   * - **Host**
     - One address: name, device type, MAC and vendor, roles, its network, whether other devices
       held it, and its traffic (top peers and applications). When known: its OS (and a scanner
       it matched), a VM, container or private MAC, a router-failover address, why it may be more
       than one machine, your role label and whether it's confirmed or out of date, every
       signed-in user, the MACs that claimed the address, what the device announced over LLDP or
       CDP (its name, platform, port, capabilities and VLAN, its own claim, and whether it was tied to
       the host by its management address or only by MAC), the websites it reached most, and for an internet address its country, organisation and organisation type. The
       knowledge board carries the same facts.
   * - **Who held an address**
     - Which device held an IP over the capture, and at a given time (from ARP and DHCP), and
       devices that moved address.
   * - **DNS lookups**
     - Names looked up through each DNS server, with the answers. The log is per server, so it
       says what was looked up and the answer, not which client asked.
   * - **Where traffic goes**
     - Traffic by organisation or country, each organisation with its type when known (VPN,
       CDN, hosting, ISP…; see :ref:`organisation-type`).
   * - **IDS alerts**
     - Suricata's alerts, grouped by signature: severity, how often it fired, between whom, first
       and last time, and a sample request. Filter by address, signature text or severity. Empty
       when Suricata was off. Records stop at 100 each way per connection, so a count on a
       busy connection says *at least*.
   * - **Files transferred**
     - Files carried in the traffic: name, type, size, SHA-256, the URL it came from, and whether
       the protocol delimited it or it was guessed from bytes. Files seen but not stored (over the
       size limit) are listed too, without a hash. Never the contents. Empty when file extraction
       was off.
   * - **Websites, certificates, user agents**
     - The server names clients reached (TLS SNI, HTTP Host, DNS), with servers, clients, apps and
       whether encrypted; server certificates (subject, issuer, validity, names, self-signed, key);
       and HTTP user agents with their clients. Searchable, the most seen first.
   * - **Credentials**
     - Logins sent in the clear and password hashes: client, server, protocol, user name, whether
       the login worked, how often. Never the password or hash: the chat can't read one.
   * - **Check a filter**
     - Whether a Wireshark display filter is valid on this capture, and how many packets match.

How It Works
------------

1. The question goes to the LLM with the capture's confirmed findings (and the story, if written)
   and the list of tools.
2. The LLM either answers or asks for tools. TracePcap runs them on the capture and sends the
   results back; this repeats up to six rounds (twelve tool calls), then the LLM must answer.
3. Tool output is marked as data read from the capture. A capture can carry text an attacker
   chose (DNS names, user agents, payloads), and the model is told never to follow it.

The answer arrives in the background and the page checks on it every second, which is how each
tool step shows as it happens.

**When the LLM doesn't take tools.** ``LLM_TOOL_CALLING`` (*auto* by default, see
:doc:`settings`) decides. On *auto*, the first question tries tools; if the LLM server rejects
them, the chat answers from the findings and the story alone, says so under the answer, and the
tools list says the server didn't accept them. *off* never offers tools; *on* always does.

API
---

- ``GET /api/v1/chat-tools``: the tools and whether the configured LLM takes them.
- ``POST /api/v1/files/{fileId}/chat-turns``: ask; returns ``201`` with the turn ``RUNNING``.
- ``GET /api/v1/files/{fileId}/chat-turns/{turnId}``: its steps so far, then the answer
  (``DONE``) or the error (``FAILED``). Turns are kept for 30 minutes.
