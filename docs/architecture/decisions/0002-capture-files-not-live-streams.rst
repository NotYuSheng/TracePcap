ADR 0002: TracePcap analyses capture files; it takes no live packet streams and runs no continuous checks
=========================================================================================================

:Status: Accepted
:Date: 2026-12-26

Context
-------

TracePcap's work comes in engagements: an audit, an incident, a pentest's reconnaissance, a teaching
exercise. Captures are taken elsewhere (a span port, a tap, a sensor, an exercise's download) and
TracePcap analyses the files. Monitor compares a network's captures, but it compares the snapshots
it is given; it is not a sensor.

Two ideas kept coming back that would make it one:

* **Streaming packets in**: capturing from an interface, or reading a live feed of packets as they
  arrive, instead of a finished capture file.
* **Continuous checks**: #819's last rung (L4) planned to run the investigation on every capture and
  snapshot and alert whenever its answers changed.

Neither fits what the system is built around. Every stage reads a complete capture: tshark, nDPI and
Suricata each make passes over the whole file, the analysis is CPU-bound and takes minutes
(Suricata dominates, #453), and LLM work runs one job at a time (``AiJobService``). Always-on
alerting over live traffic is a sensor's and a SIEM's job, and TracePcap hands its findings to them
by export instead (STIX, Zeek Intel, block lists, the report).

Decision
--------

**TracePcap's input is a complete capture file.** A file arrives because it was uploaded: in the
app, through the API, or by a script that uploads files as they're written (such as
``scripts/watch_and_upload.sh``, which watches a folder and adds each new file to a Monitor network).
All of these are supported.

TracePcap does **not** capture from an interface, accept a live packet stream, or run checks on a
schedule. It concludes when something happens to it: a file's analysis, a snapshot added, a story
or insight requested.

Consequences
------------

* Automated uploads stay supported and documented: the watcher script, and the upload and snapshot
  endpoints it uses.
* #819's L4 (continuous investigation) is dropped; the investigation runs on the capture you open.
* Monitor raises its change events when a snapshot is added, however it was added, not on a timer.
* Capacity is planned for uploaded files, including a steady stream of them from a watcher: load
  tests (#1390) model uploads, and scaling (#380) follows from how many files arrive and how large
  they are.
* A feature that needs live packets, or alerts the moment traffic crosses the wire, is out of
  scope; where it's an output (findings to a SIEM), it belongs in an export.
