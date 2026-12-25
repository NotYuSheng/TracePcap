# Story agent scorecard

What the story's LLM investigation names against the published answer keys (#624). Regenerate with `python3 eval/run_agent_eval.py` (`--ablate all` for the per-tool runs).

- Cases run: **10** of 10 (STRRAT is never run: it is the analyst's own capture)

## By run

| Run | Key facts named | Made-up addresses | Lookups | Minutes |
|---|---|---|---|---|
| all tools | 33 / 33 | 0 ✅ | 100 | 57.2 |

## Tools, with all of them offered

*Surfaced*: a lookup's summary named a key fact the model hadn't put in its arguments.

| Tool | Calls | Failed | Surfaced a key fact |
|---|---|---|---|
| `get_findings` | 6 | 0 | 4 |
| `find_conversations` | 22 | 2 | 0 |
| `traffic_over_time` | 4 | 0 | 0 |
| `get_host` | 23 | 0 | 3 |
| `who_held_address` | 8 | 0 | 0 |
| `dns_lookups` | 5 | 0 | 0 |
| `where_traffic_goes` | 0 | 0 | 0 |
| `ids_alerts` | 11 | 0 | 2 |
| `extracted_files` | 7 | 0 | 0 |
| `check_filter` | 0 | 0 | 0 |
| `count` | 6 | 0 | 0 |
| `artifacts` | 2 | 0 | 0 |
| `credentials` | 6 | 0 | 0 |

## 2024-08-15-warmcookie

**all tools**: named 6 / 6, 0 made up; 10 lookups, stopped: calls; hypotheses: 4 supported; 406 s

## 2025-01-22-fake-authenticator

**all tools**: named 7 / 7, 0 made up; 10 lookups, stopped: calls; hypotheses: 3 supported, 1 refuted; 371 s

## 2026-01-31-lumma

**all tools**: named 6 / 6, 0 made up; 10 lookups, stopped: calls; hypotheses: 1 supported, 2 refuted, 1 open; 305 s

## 2026-11-10-netsupport

**all tools**: named 6 / 6, 0 made up; 10 lookups, stopped: calls; hypotheses: 1 supported, 1 refuted, 2 open; 390 s

## pcap-attack-kerbrute

**all tools**: named 2 / 2, 0 made up; 10 lookups, stopped: calls; hypotheses: 3 supported, 1 open; 245 s

## pcap-attack-netshareenum

**all tools**: named 0 / 0, 0 made up; 10 lookups, stopped: calls; hypotheses: 3 supported; 180 s

## pcap-attack-psexec

**all tools**: named 2 / 2, 0 made up; 10 lookups, stopped: calls; hypotheses: 3 supported, 1 open; 260 s

## pcap-attack-psloggedon

**all tools**: named 0 / 0, 0 made up; 10 lookups, stopped: calls; hypotheses: 1 supported, 2 open, 1 refuted; 351 s

## pcap-attack-skeleton-key

**all tools**: named 2 / 2, 0 made up; 10 lookups, stopped: calls; hypotheses: 1 supported, 1 open, 2 refuted; 411 s

## pcap-attack-smbexec

**all tools**: named 2 / 2, 0 made up; 10 lookups, stopped: calls; hypotheses: 2 supported, 1 open, 1 refuted; 511 s
