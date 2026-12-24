File Extraction
===============

File Extraction recovers objects transmitted over the network — images,
documents, binaries, archives, and more — directly from PCAP payloads.

Enabling Extraction
-------------------

File extraction is enabled by default. To skip it for an upload, untick
**Files in the traffic** under **Analyse with** on the home page before
choosing the file.

Either way, extraction cannot be added retroactively — re-upload the file
if you need extracted files for a capture processed without it.

Extraction Methods
------------------

TracePcap takes files from what carried them (HTTP, SMB, email, TFTP), then
carves what is left from raw streams:

HTTP Object Extraction
~~~~~~~~~~~~~~~~~~~~~~

The backend runs ``tshark --export-objects http,<tmpdir>`` to extract HTTP
response bodies as files. A second tshark pass correlates each exported file
back to its source conversation by the name tshark gives it: the last part of
the request URI, query string included, with ``?`` and other characters a
file name can't hold percent-encoded (``/managements?id=1`` becomes
``managements%3fid=1``). Each file also records its **source URL**
(``http://host/path?query``), shown under its name and searchable.

A file is named what the server called it when it said so (the
``Content-Disposition`` header: ``Invoice 876597035_003.zip``, not
``managements%3f16553a…``); otherwise it keeps tshark's name.

SMB, Email and TFTP
~~~~~~~~~~~~~~~~~~~

Files moved over other protocols are taken too, each with where it came from
(shown under its name on the Files page, and searchable):

- **SMB** (``tshark --export-objects smb``): files copied over Windows shares,
  with the share and path, such as lateral movement or ransomware staging.
- **Email** (``tshark --export-objects imf``): each message as an ``.eml`` with
  its From, To and Subject. Each **attachment** is a file of its own ("Email
  attachment"), linked to its ``.eml``.
- **TFTP**: transfers put back together from their data blocks, with the file
  name the client asked for, since the bundled tshark exports none.

Each is matched to its conversation (SMB by the request that named the file,
email by its subject, TFTP by its endpoints), and those conversations aren't
carved again. The Files page's **Method** filter picks them out.

Stream Extraction (Aho-Corasick + Apache Tika)
~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~~

For non-HTTP traffic, TracePcap reconstructs raw TCP/UDP stream payloads for
candidate conversations (up to 50 streams per PCAP) and scans them using an
**Aho-Corasick** multi-pattern search for known file magic byte sequences
(e.g. ``%PDF-``, ``PK\x03\x04`` for ZIP, ``\xFF\xD8`` for JPEG). Each
candidate match position is then confirmed by **Apache Tika**, which performs
a definitive magic-byte check. This O(n) approach replaces a sliding-window
scan and keeps Tika calls proportional to actual matches rather than stream
length.

A maximum of 5 files per stream are extracted to prevent runaway extraction
on synthetic or binary-heavy payloads.

Two kinds of stream are never carved, because any "file" found in them is a
coincidence of bytes:

- **Encrypted streams** (TLS, QUIC, SSH and VPN protocols, or any stream with a
  TLS handshake): the payload is ciphertext.
- **Streams already exported** as HTTP, SMB, email or TFTP objects: carving
  only finds fragments of the same files again.

Carved files are guesses either way. The **Downloaded file** answer in the
Investigation panel only ever lists files from a real HTTP transfer.

MIME Detection
--------------

Every extracted file — from either method — is passed through **Apache Tika**
for content-based MIME type detection. This is independent of any filename
extension or HTTP header, ensuring correct identification even when headers
are absent or misleading. Tika also resolves the appropriate file extension
from the detected MIME type.

Size Limit
----------

Individual extracted files larger than **50 MB** are discarded to avoid
excessive MinIO storage consumption.

Viewing Extracted Files
-----------------------

Go to **Artifacts → Files** for a PCAP (the old *Extracted Files* links land there). Its **from tshark and Tika** tag explains how files are found and the per-file size limit. Each file is listed with:

- Filename (original or auto-generated)
- MIME type (Tika-detected)
- Size
- Source conversation (src IP : src port → dst IP : dst port)
- Extraction method (``tshark_http`` / stream)

MIME Type Filter
~~~~~~~~~~~~~~~~

A collapsible **Filters** panel above the file list shows pill buttons for
every MIME type present in the loaded files. Select one or more to narrow the
list. The file count badge updates to ``X / Y files`` while a filter is
active. **Select All** and **Clear** shortcuts appear in the pill header.

Media Preview
~~~~~~~~~~~~~

Files with a browser-natively playable MIME type (images, audio, video) show
a **Preview** button. Clicking it opens an inline modal with the file rendered
directly in the browser — no download required. The preview endpoint returns
``Content-Disposition: inline`` so the browser handles rendering.

Download Safety Disclaimer
~~~~~~~~~~~~~~~~~~~~~~~~~~

Clicking **Download** on any extracted file shows a safety disclaimer modal
before the download begins, reminding you that extracted files may be
malicious.

Bulk Download
-------------

Select multiple files and click **Download Selected** to receive them in a
ZIP archive. Individual files can be downloaded directly via the row action
button.


Scanning extracted files
------------------------

Each extracted file can be checked against a **malware hash list** — a local file of
known-malware SHA-256 hashes: one SHA-256 per line, optionally ``<sha256>,<family>``,
or a quoted CSV export such as `MalwareBazaar <https://bazaar.abuse.ch/>`_'s (the
SHA-256 is found wherever it sits on the line). Point ``MALWARE_HASHLIST_PATH``
at it; it is loaded once at startup and never fetched at runtime, so the check stays
offline. Empty (the default) leaves the check off.

A file whose SHA-256 is on the list is shown with a red **Malicious** badge on
**Artifacts → Files**, with the malware family. The verdict is set as each file is
extracted, so a capture analysed before the list was configured is re-checked by
re-uploading it (a backfill of already-stored files is a planned follow-up). This is the first of the file-scanning
checks; ClamAV, YARA and an opt-in VirusTotal lookup are planned (#1488).
