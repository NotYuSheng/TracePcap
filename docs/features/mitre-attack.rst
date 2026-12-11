MITRE ATT&CK
============

The **ATT&CK** tab lists what a capture shows of an attack, tactic by tactic, using the
14 tactics of `MITRE ATT&CK Enterprise <https://attack.mitre.org/>`_. The Overview has
a compact version: one square per tactic, coloured by status, with a link to the tab.

Tactics
-------

Each tactic shows its status on this capture, the same statuses Story uses:

- **Answered**: one of TracePcap's checks concluded something for it.
- **Open**: there is evidence to look at, from a check or from IDS alerts tagged with
  it. **No check yet** means open with nothing to look at: no check covers the
  tactic and nothing here is tagged with it.
- **Ruled out**: the checks tested the candidates and rejected them.
- **Not observable**: a capture can't show it, or this one lacks the traffic that would.

Under each tactic are its techniques. Click a tactic to open its drawer: each
technique with the evidence behind it, links to the conversations to look at, and the
hosts that took part.

Where each tag comes from
-------------------------

Every technique says where its tag came from, since they deserve different trust:

- **Rule author**: the IDS rule's own ATT&CK metadata. About half of the bundled
  Emerging Threats rules carry it.
- **TracePcap check**: one of TracePcap's checks. A check claims a technique only when
  its answer shows it: a C2 on a port no service uses is *T1571 Non-Standard Port*, a
  service started on another host over SMB is *T1021.002* and *T1569.002*.
- **Rule class, tactic only**: a rule with no tag of its own, placed by its class
  (``command-and-control`` → Command and Control). It never names a technique, and it
  never overturns a check's verdict.

A rule's own tag or a check can reopen a tactic the checks ruled out, or one that
rarely shows on the wire, because the capture holds evidence for it. A tactic that
never shows in traffic, such as Resource Development, keeps its status.

Attack flow
-----------

Pick a host to see the tactics it took part in, earliest first, from the IDS alerts it
sent or received and the checks that name it. An alert belongs to its internal side
(the victim), or to both sides when neither is internal; a C2 check's step belongs to the
internal hosts that talked to the server. Repeats merge into one step
with how often and over what span.

The same tags appear on each IDS alert in a conversation's details.

In the story
------------

The story's writer is given the capture's tags and tags each part of the story with
the tactics and techniques it describes. A part shows them as chips linking to this
tab, with the evidence behind each and where its tag came from, and a line under the
headline counts the tactics. The writer can only cite ids the capture's tags hold: any
other id it writes is dropped. Stories written before this carry no tags; regenerate
one to get them.

Filtering, exporting and reporting
----------------------------------

- **Conversations by tactic or technique.** The Conversations filter has a *MITRE
  ATT&CK* section listing the tactics and techniques this capture's IDS alerts carry,
  with how many alerts carry each. Choosing one shows the conversations those alerts
  fired on; a parent technique (``T1021``) includes its sub-techniques. A tactic's
  drawer links straight to them (*Show its conversations*). Tags from TracePcap's own
  checks have no alerts behind them, so they don't filter conversations.
- **ATT&CK Navigator layer.** *Navigator layer* on this tab downloads the capture's
  techniques as a layer file for MITRE's ATT&CK Navigator (Enterprise, layer format
  4.5). Each technique's score is the evidence behind it and its comment says where
  its tag came from; tactic-only tags are listed in the layer's description.
- **PDF report.** The full report has a *MITRE ATT&CK* section: each tactic with
  something to say, its status and techniques with their sources, and the rest summed
  up in a line.

Your own calls
--------------

A tag TracePcap got wrong, or a technique it missed, is yours to correct, from a
tactic's drawer:

- **I disagree** on a technique dismisses TracePcap's tags of it from this capture,
  whatever their source, with your reason. It's listed under *Dismissed by an analyst*,
  with who and why, and **Undo** puts it back.
- **Add a technique** adds one by hand: its id (or none, for the tactic alone), its
  name and what in the capture shows it. It's tagged *Added by* you, counts as evidence
  for its tactic (a tactic it reopens says you added it), and **Remove** takes it out.

A dismissal never removes an analyst's addition: the two are stored apart, as human
overrides under ``attack-technique-dismissed`` and ``attack-technique-added`` (key
``TA0011:T1071``, or ``TA0011:-`` for a tactic alone). So they're audited with the
actor, need the same permission as any other answer you change, and carry through the
tab, the attack flow, the story, the conversation filter, the report and the Navigator
layer.

Your detection rules
--------------------

A detection rule can name the tactic, and optionally the technique, its matches show
(see :doc:`custom-signatures`). Its matches then tag that tactic as *Detection rule*,
counting the conversations it matched, and the conversation filter finds them. A
dismissal covers a rule's tag like any other.

In the Network Monitor
----------------------

When a capture added to a monitored network shows a technique no earlier capture of
the network showed, Monitor raises a WARNING ``ATTACK_TECHNIQUE_NEW`` change event,
and the network's Inventory has an **ATT&CK** tab: each tactic across the captures
(see :doc:`network-monitor`).

The techniques also travel with a capture's indicators of compromise, as STIX
attack-patterns (see :doc:`indicator-export`).

How the tags are made: :doc:`../architecture/investigation-framework`.
API: ``GET /api/v1/files/{fileId}/investigation`` (each tactic's ``techniques``, and
``attackFlow``, each host's steps); ``GET /api/v1/conversations/{fileId}?attack=TA0011``
and ``GET /api/v1/conversations/{fileId}/attack-options``;
``GET /api/v1/files/{fileId}/attack-navigator-layer``.
