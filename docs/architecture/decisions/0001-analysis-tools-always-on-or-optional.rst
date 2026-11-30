ADR 0001: An analysis tool is always on unless it costs enough to switch off
============================================================================

:Status: Accepted
:Date: 2026-11-30

Context
-------

An analysis runs several tools over the capture: nDPI, tshark (protocol labels, user agents, VLANs,
IP fragments), Suricata, file extraction, and more to come. Each upload offered a switch for nDPI,
Suricata and file extraction, and tshark's pass rode on nDPI's switch only because the two once
ran inside one ``if``. Turning nDPI off therefore also dropped VLANs, fragments, protocol labels
and user agents, none of which nDPI produces: a quieter, thinner analysis nobody asked for.

Measured on a 25 MB, 39k-packet capture (the 2025-01-22 malware exercise):

========================  ===================================================
nDPI                      0.1 s
tshark enrichment         1 s
Suricata                  about 20 s cold, plus hundreds of MB of memory
File extraction           varies; stores carved files in object storage
========================  ===================================================

Decision
--------

A tool **always runs** unless switching it off buys something real. A switch is offered only when
at least one of these holds:

* **Cost:** it takes a large share of the analysis time or memory (Suricata), so a bulk upload, a
  small or offline machine, or a quick look is a fair reason to skip it.
* **What it keeps:** it stores something a deployment may not be allowed to keep (file extraction
  carves files out of the traffic, which can be malware samples or confidential documents), or
  uses meaningful disk.
* **External dependency:** it needs something a deployment may not have (an LLM for the story).

Otherwise it runs every time, and nothing else is tied to another tool's switch: a tool that
depends on another's output says so in its ``Extractor#order()`` and degrades on its own.

Today: **nDPI and tshark enrichment always run**; **Suricata** and **file extraction** keep their
switches; the story keeps its own (it needs an LLM).

Consequences
------------

* The upload, re-analyse and Monitor snapshot forms offer only the switches that matter.
* The API still accepts ``enableNdpi`` so existing clients keep working, but ignores it; files
  analysed earlier without nDPI still show that they were.
* A new analysis tool starts from this question: does it cost enough, keep enough, or depend on
  enough to deserve a switch? If not, it always runs. Record the answer in its pull request.
