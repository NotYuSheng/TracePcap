# Story agent scorecard

What the story's LLM investigation names against the published answer keys (#624). Regenerate with `python3 eval/run_agent_eval.py` (`--ablate all` for the per-tool runs).

- Cases run: **9** of 10 (STRRAT is never run: it is the analyst's own capture)

## By run

| Run | Key facts named | Made-up addresses | Lookups | Minutes |
|---|---|---|---|---|
| all tools | 23 / 26 | 0 ✅ | 87 | 38.9 |
| no tools (two-phase chain) | 20 / 26 (-3) | 0 ✅ | 0 | 49.4 |

## Tools, with all of them offered

*Surfaced*: a lookup's summary named a key fact the model hadn't put in its arguments.

| Tool | Calls | Failed | Surfaced a key fact |
|---|---|---|---|
| `get_findings` | 4 | 0 | 3 |
| `find_conversations` | 23 | 1 | 0 |
| `traffic_over_time` | 5 | 0 | 0 |
| `get_host` | 18 | 0 | 3 |
| `who_held_address` | 12 | 0 | 0 |
| `dns_lookups` | 6 | 0 | 0 |
| `where_traffic_goes` | 2 | 0 | 0 |
| `ids_alerts` | 9 | 0 | 2 |
| `extracted_files` | 4 | 0 | 0 |
| `check_filter` | 4 | 0 | 0 |

## 2024-08-15-warmcookie

**all tools**: named 5 / 6, 0 made up; 10 lookups, stopped: calls; hypotheses: 3 supported, 1 open; 361 s
  - missed victim.mac: 00:1c:bf:03:54:82
**no tools (two-phase chain)**: named 4 / 6, 0 made up; 0 lookups, stopped: answered; hypotheses: none; 395 s
  - missed victim.mac: 00:1c:bf:03:54:82; victim.hostname: DESKTOP-H8ALZBV

## 2025-01-22-fake-authenticator

Not run: error story job FAILED: {'message': 'Failed to reach the LLM service: I/O error on POST request for "http://100.64.0.2/v1/chat/completions": Read timed out', 'errorCode': 'LLM_TIMEOUT', 'promptText': None, 'promptTokens': None, 'contextLength': None}

## 2026-01-31-lumma

**all tools**: named 5 / 6, 0 made up; 10 lookups, stopped: calls; hypotheses: 3 supported, 1 open, 1 refuted; 340 s
  - missed victim.mac: 00:21:5d:c8:0e:f2
**no tools (two-phase chain)**: named 4 / 6, 0 made up; 0 lookups, stopped: answered; hypotheses: none; 445 s
  - missed victim.mac: 00:21:5d:c8:0e:f2; victim.hostname: DESKTOP-ES9F3ML

## 2026-11-10-netsupport

**all tools**: named 5 / 6, 0 made up; 10 lookups, stopped: calls; hypotheses: 4 supported; 355 s
  - missed victim.mac: 00:12:f0:e5:17:43
**no tools (two-phase chain)**: named 4 / 6, 0 made up; 0 lookups, stopped: answered; hypotheses: none; 440 s
  - missed victim.mac: 00:12:f0:e5:17:43; victim.hostname: DESKTOP-5OMVI3L

## pcap-attack-kerbrute

**all tools**: named 2 / 2, 0 made up; 10 lookups, stopped: calls; hypotheses: 3 supported; 225 s
**no tools (two-phase chain)**: named 2 / 2, 0 made up; 0 lookups, stopped: answered; hypotheses: none; 440 s

## pcap-attack-netshareenum

**all tools**: named 0 / 0, 0 made up; 8 lookups, stopped: answered; hypotheses: 2 supported, 2 refuted; 120 s
**no tools (two-phase chain)**: named 0 / 0, 0 made up; 0 lookups, stopped: answered; hypotheses: none; 175 s

## pcap-attack-psexec

**all tools**: named 2 / 2, 0 made up; 10 lookups, stopped: calls; hypotheses: 2 supported, 2 open; 185 s
**no tools (two-phase chain)**: named 2 / 2, 0 made up; 0 lookups, stopped: answered; hypotheses: none; 195 s

## pcap-attack-psloggedon

**all tools**: named 0 / 0, 0 made up; 10 lookups, stopped: calls; hypotheses: 2 supported, 1 open, 1 refuted; 265 s
**no tools (two-phase chain)**: named 0 / 0, 0 made up; 0 lookups, stopped: answered; hypotheses: none; 275 s

## pcap-attack-skeleton-key

**all tools**: named 2 / 2, 0 made up; 10 lookups, stopped: calls; hypotheses: 4 supported; 315 s
**no tools (two-phase chain)**: named 2 / 2, 0 made up; 0 lookups, stopped: answered; hypotheses: none; 290 s

## pcap-attack-smbexec

**all tools**: named 2 / 2, 0 made up; 9 lookups, stopped: answered; hypotheses: 3 supported; 165 s
**no tools (two-phase chain)**: named 2 / 2, 0 made up; 0 lookups, stopped: answered; hypotheses: none; 310 s
