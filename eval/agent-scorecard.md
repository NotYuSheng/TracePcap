# Story agent scorecard

What the story's LLM investigation names against the published answer keys (#624). Regenerate with `python3 eval/run_agent_eval.py` (`--ablate all` for the per-tool runs).

- Cases run: **9** of 10 (STRRAT is never run: it is the analyst's own capture)

## By run

| Run | Key facts named | Made-up addresses | Lookups | Minutes |
|---|---|---|---|---|
| all tools | 24 / 27 | 0 ✅ | 89 | 39.9 |
| no tools (two-phase chain) | 21 / 27 (-3) | 0 ✅ | 0 | 39.8 |

## Tools, with all of them offered

*Surfaced*: a lookup's summary named a key fact the model hadn't put in its arguments.

| Tool | Calls | Failed | Surfaced a key fact |
|---|---|---|---|
| `get_findings` | 5 | 0 | 4 |
| `find_conversations` | 28 | 1 | 0 |
| `traffic_over_time` | 1 | 0 | 0 |
| `get_host` | 19 | 0 | 3 |
| `who_held_address` | 11 | 0 | 0 |
| `dns_lookups` | 9 | 0 | 0 |
| `where_traffic_goes` | 1 | 0 | 0 |
| `ids_alerts` | 7 | 0 | 1 |
| `extracted_files` | 5 | 0 | 0 |
| `check_filter` | 3 | 0 | 0 |

## 2024-08-15-warmcookie

Not run: error story job FAILED (LLM_TIMEOUT)

## 2025-01-22-fake-authenticator

**all tools**: named 6 / 7, 0 made up; 10 lookups, stopped: calls; hypotheses: 3 supported, 1 refuted, 1 open; 320 s
  - missed victim.mac: 00:d0:b7:26:4a:74
**no tools (two-phase chain)**: named 5 / 7, 0 made up; 0 lookups, stopped: n/a (two-phase chain); hypotheses: none; 365 s
  - missed victim.mac: 00:d0:b7:26:4a:74; victim.hostname: DESKTOP-L8C5GSJ

## 2026-01-31-lumma

**all tools**: named 5 / 6, 0 made up; 10 lookups, stopped: calls; hypotheses: 2 supported, 2 refuted; 320 s
  - missed victim.mac: 00:21:5d:c8:0e:f2
**no tools (two-phase chain)**: named 4 / 6, 0 made up; 0 lookups, stopped: n/a (two-phase chain); hypotheses: none; 375 s
  - missed victim.mac: 00:21:5d:c8:0e:f2; victim.hostname: DESKTOP-ES9F3ML

## 2026-11-10-netsupport

**all tools**: named 5 / 6, 0 made up; 10 lookups, stopped: calls; hypotheses: 3 supported, 1 refuted; 290 s
  - missed victim.mac: 00:12:f0:e5:17:43
**no tools (two-phase chain)**: named 4 / 6, 0 made up; 0 lookups, stopped: n/a (two-phase chain); hypotheses: none; 310 s
  - missed victim.mac: 00:12:f0:e5:17:43; victim.hostname: DESKTOP-5OMVI3L

## pcap-attack-kerbrute

**all tools**: named 2 / 2, 0 made up; 10 lookups, stopped: calls; hypotheses: 4 supported; 265 s
**no tools (two-phase chain)**: named 2 / 2, 0 made up; 0 lookups, stopped: n/a (two-phase chain); hypotheses: none; 175 s

## pcap-attack-netshareenum

**all tools**: named 0 / 0, 0 made up; 9 lookups, stopped: answered; hypotheses: 2 supported, 1 open; 150 s
**no tools (two-phase chain)**: named 0 / 0, 0 made up; 0 lookups, stopped: n/a (two-phase chain); hypotheses: none; 135 s

## pcap-attack-psexec

**all tools**: named 2 / 2, 0 made up; 10 lookups, stopped: calls; hypotheses: 2 supported, 1 refuted, 1 open; 190 s
**no tools (two-phase chain)**: named 2 / 2, 0 made up; 0 lookups, stopped: n/a (two-phase chain); hypotheses: none; 195 s

## pcap-attack-psloggedon

**all tools**: named 0 / 0, 0 made up; 10 lookups, stopped: calls; hypotheses: 2 supported, 2 refuted; 295 s
**no tools (two-phase chain)**: named 0 / 0, 0 made up; 0 lookups, stopped: n/a (two-phase chain); hypotheses: none; 335 s

## pcap-attack-skeleton-key

**all tools**: named 2 / 2, 0 made up; 10 lookups, stopped: calls; hypotheses: 4 supported; 340 s
**no tools (two-phase chain)**: named 2 / 2, 0 made up; 0 lookups, stopped: n/a (two-phase chain); hypotheses: none; 265 s

## pcap-attack-smbexec

**all tools**: named 2 / 2, 0 made up; 10 lookups, stopped: calls; hypotheses: 4 supported; 225 s
**no tools (two-phase chain)**: named 2 / 2, 0 made up; 0 lookups, stopped: n/a (two-phase chain); hypotheses: none; 230 s
