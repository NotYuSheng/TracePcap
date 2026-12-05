PCAP Upload & Management
========================

TracePcap accepts PCAP, PCAPNG, and CAP files via a drag-and-drop interface.
Files are stored in MinIO object storage and analysed asynchronously.

Supported Formats
-----------------

- ``.pcap`` — libpcap format
- ``.pcapng`` — next-generation capture format
- ``.cap`` — Wireshark capture format

Upload Limit
------------

The default maximum file size is **512 MB**. It is derived from the
``APP_MEMORY_MB`` memory budget (max upload = 25% of it), not set directly —
see :doc:`../configuration/environment-variables`.

The Home Page
-------------

The home page has two columns:

- **Analyse a capture** on the left: the drop zone, the analysis stages
  ("Analyse with", below), and how long captures are kept.
- On the right, **Recent activity** with **All Uploads** under it, five captures to a page.

**Recent activity** shows the three latest events:

- captures analysed, still analysing or failed, each linking to its analysis;
- captures due for deletion within three hours, at the top;
- the latest change people made, taken from the audit log. A run of edits to
  one network map is one line, linking to that capture's map.

**All changes** opens the full audit log in Settings.

With no captures yet, the page is a first-run screen instead: what TracePcap
does, the same drop zone and stages, and the three steps.

Analyse With
------------

The stages to run are on the home page, under the drop zone. Set them before
you choose files; there is no popup afterwards.

- **Intrusion alerts** (Suricata): known attack signatures. **Off by
  default**, because it is the slowest stage.
- **Files in the traffic**: HTTP object and raw stream extraction from
  TCP/UDP payloads (see :doc:`file-extraction`). On by default.

Turning a stage off shortens analysis of a large capture.

Application detection (nDPI, see :doc:`ndpi-analysis`) and tshark enrichment
always run: together they take about a second on a 25 MB capture, and much of
the analysis depends on them (see
:doc:`/architecture/decisions/0001-analysis-tools-always-on-or-optional`).

Two more options sit with them:

- **Write the story when analysis finishes**: the LLM writes the capture's
  :doc:`story <story-mode>` in the background once analysis completes, so it is
  ready when you open the Story tab. Stories are written one at a time, so a
  batch of uploads queues behind each other rather than all going to the model
  at once. **Off by default**, and only shown when an LLM is configured. While
  it is on its way the Story tab says so and fills in by itself; if it fails
  (the LLM server is unreachable, say), the tab says why and offers to try
  again.
- **Delete after <retention>**: **on by default**. Untick it to keep the
  capture until you delete it; file retention then skips it. Only shown when
  file retention is on.

Duplicate Detection
-------------------

TracePcap computes a **SHA-256** hash of each uploaded file by streaming it
through a ``MessageDigest``. If a file with the same hash already exists in
the database, the upload is rejected and you are linked to the existing
analysis. This prevents redundant processing and storage.

Processing Progress
-------------------

The whole **Analyse a capture** panel is the drop target, and the purple drop
box is also a button: click it to choose files. While you drag
files over it, it says how many captures will be analysed and with which
stages.

Each file then becomes a row in the panel, with no dialog, so the rest of the
page stays usable:

- **Uploading**: a bar and how much has been sent.
- **Analysing**: the current stage, e.g. "Stage 2 of 5: Detecting applications
  & threats".
- **Ready**: the packet count and an **Open** button.

Problems stay as rows with a plain reason:

- a file **already analysed** is not uploaded again, and the row links to its
  analysis;
- a file that is **too big** or **not a capture** says so, and what to do.

**Clear these** removes the finished rows. Click the drop box again to add
more files while others are still going.

A single file opens its analysis as soon as it is uploaded, on a progress view
that shows each stage. Analysis runs in the background, so you can leave and
come back.

Managing Uploads
----------------

**Your captures**, on the home page under Recent activity, lists each capture.
Each row has a **star**, its name (a link to its analysis), its size, packet
count and upload time, its status, and a **⋯** menu with **Open**,
**Re-analyse…**, the retention choices (see :ref:`capture-retention`) and
**Delete**. Deleting removes both the database metadata and the object from
MinIO.

The star marks a capture as a **favourite**. Favourites are personal: your
account's own when login is on, or the one shared profile when it's off. The
same star sits beside the capture's name on every tab of its analysis.

Above the list:

- **Search** matches capture names.
- **Chips** narrow it to **Favourites**, **Expiring soon**, **Kept with a
  network** or **Failed**, each with its count.
- **Show monitor uploads** adds captures uploaded straight into a monitored
  network. They are hidden by default.

Tick captures to select them, across pages if you like. A bar then appears at
the foot of the list:

- **Compare**: view two or more together (see :doc:`comparison`).
- **Merge into one**: combine them into a new capture and analyse it.
- **Delete N**: delete the selected captures.
- **Clear**: drop the selection.

Each capture has exactly one **status**, in its own column:

.. list-table::
   :header-rows: 1
   :widths: 20 50 30

   * - Status
     - Means
     - Button
   * - Queued
     - Uploaded, waiting for analysis to start.
     - Watch
   * - Analysing
     - Being analysed.
     - Watch
   * - Ready
     - Analysed and kept.
     - Open
   * - Expiring soon
     - Ready, but deleted within two hours by file retention. The row says
       how long is left.
     - Open, Keep 7 days longer
   * - Failed
     - Analysis stopped. Open it to see why.
     - See why

Anything else is a grey **note** under the name, only when it applies:

- **Kept with <network>**: the capture is a snapshot of that monitored network,
  so file retention never deletes it. The note links to the network.
- **Kept until deleted**: kept forever (*Delete after* unticked at upload, or
  **Keep forever** later), so file retention never deletes it.
- **Kept until <date>**: someone kept it past the retention window; it's
  deleted then.
- **Without Suricata** (or nDPI, or file extraction): that tool was switched
  off at upload. This is a choice, not a fault.
- **Story queued**, **Writing story**, **Story ready** or **Story failed**: the
  story asked for at upload. *Story ready* links to the Story tab.
- **Rules changed since**: detection rules changed after the capture was
  analysed. The note links to the rules in Settings, where you can re-apply
  them.
- **Packets removed**: packet retention deleted the raw packets. The
  conversations and results remain.

.. _capture-retention:

File Retention
~~~~~~~~~~~~~~

By default, uploaded files are automatically deleted **12 hours** after upload.
This window is configurable via the ``FILE_RETENTION_HOURS`` environment
variable. Set ``FILE_RETENTION_ENABLED=false`` to disable automatic deletion
entirely (see :doc:`../configuration/environment-variables`). A capture uploaded
with *Delete after* unticked is never deleted by retention, whatever the window.

Each capture's retention can be changed after upload, from its row's **⋯** menu
or the **Retention** card on its **Capture** tab. The card says when the capture
is deleted and why (the retention window, a date someone set, or kept forever):

- **Keep 1 day / 7 days / 30 days longer**: moves its deletion that far past
  whichever is later, now or when it would have been deleted, so choosing twice
  adds up. A capture can be kept at most a year by date.
- **Keep forever**: never deleted by retention.
- **Let it expire** (for a capture kept forever) or **Back to the retention
  window** (for one kept to a date): it goes back to being deleted the retention
  window after upload. If that time has passed, the next cleanup deletes it.

.. note::

   Monitor Network files are **exempt by default** from automatic deletion.
   They persist until you manually delete the network or the individual
   snapshot, unless a custom monitor retention period is explicitly configured.
   This includes a capture uploaded for analysis and later added to a network:
   from then on it follows the monitor retention, not ``FILE_RETENTION_HOURS``.
