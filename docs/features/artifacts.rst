Artifacts
=========

The **Artifacts** tab gathers everything a capture revealed in one place, so you
can answer "what's in it?" without visiting the network diagram's server panels,
each conversation and each host one at a time (#1528).

Pick a section on the left; each shows its count. Every section is searchable and
paginated, sorted most-seen first, and every address in it opens that host's
conversations.

Beside each section's heading, a **from …** tag (``from tshark``, ``from tshark and
Tika``) names where its rows come from; click it for how they are worked out and
what can't appear (encrypted DNS, HTTPS requests, TLS 1.3 certificates).

.. list-table::
   :header-rows: 1
   :widths: 18 82

   * - Section
     - What it lists
   * - Files
     - Files carried over HTTP, SMB, email and TFTP, and files carved from the raw
       traffic. See :doc:`file-extraction`.
   * - Websites
     - Every server name the capture's clients reached, from TLS SNI, the HTTP
       ``Host`` header or a DNS answer: how many conversations and clients, which
       servers answered, the bytes, the app, and a lock when any of it was TLS.
   * - DNS lookups
     - Every name looked up, merged across every DNS server: the record types, how
       many lookups, what it resolved to, or the response code when it didn't
       resolve (NXDOMAIN and the like).
   * - Web requests
     - Every path a web server in the capture served (plain HTTP only; HTTPS is
       encrypted): the method, how many requests, the most common status, the
       errors, the content type and the server software.
   * - Certificates
     - Every server certificate seen in a TLS handshake: subject, issuer, validity
       (flagged when expired), the names it covers, the key, and the servers that
       sent it. Self-signed certificates are flagged. TLS 1.3 encrypts the
       certificate, so only older handshakes show one.
   * - User agents
     - Every HTTP user agent, the software a client says it is, and the clients
       that sent it. A script or an unusual tool stands out here.

Coming next: accounts and credentials (masked by default, revealed only through an
audited action), emails, the devices that announced themselves, and CSV export of
every section.

API
---

``GET /api/v1/files/{fileId}/artifacts`` returns each section's count. Each section
is ``GET /api/v1/files/{fileId}/artifacts/{section}`` (``websites``, ``dns-names``,
``web-requests``, ``certificates``, ``user-agents``), with ``q`` (a case-insensitive
search), ``page`` and ``pageSize`` (at most 200), returning the usual paged response.
