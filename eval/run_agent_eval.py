#!/usr/bin/env python3
"""Story agent evaluation (#624): what the LLM investigation adds, tool by tool.

`run_eval.py` scores the *deterministic* answers against published answer keys. This scores the
*story*: it writes each case's story on the running stack and reads it against the same key.

Per case it reports:

- **Key facts named**: which of the key's values (victim address, MAC and name, account, malware
  family, C2 addresses, the hosts of a lateral move or a Kerberos attack) the story names anywhere
  (headline, parts, highlights, timeline, the agent's hypotheses).
- **Made-up addresses**: IPv4 addresses the story names that no conversation in the capture has.
  The trust-killing failure; it should stay 0. An address seen only inside a DNS answer counts
  here too, so read the story before calling one invented.
- **The agent's run**: why it stopped, how many lookups, and per tool how many calls, how many
  failed, and how many came back with a key fact the model hadn't asked about (it was in the
  lookup's summary line, not its arguments).

With `--no-tools`, each case also runs with every tool held back, so the story takes the fixed
two-phase chain: what the agent adds at all. With `--ablate`, each case runs again once per tool with that tool held back (`withoutTools` on the
story job). A tool earns its place if holding it back costs key facts. That's the "quality
measurement per tool added" #624 asks for, and it costs one story per tool per case: minutes
each on a local model.

The STRRAT case is never run: its capture is the analyst's own working file, and a story run
writes to it.

Usage:
  python3 eval/run_agent_eval.py                       # every case, all tools
  python3 eval/run_agent_eval.py --cases pcap-attack-psexec,2026-11-10-netsupport
  python3 eval/run_agent_eval.py --no-tools            # and once with no agent
  python3 eval/run_agent_eval.py --ablate all          # and once without each tool
  python3 eval/run_agent_eval.py --ablate ids_alerts,dns_lookups --upload-missing

Writes eval/agent-scorecard.md and eval/agent-scorecard.json (or --out-dir).
Exit 0 when nothing was made up, 1 when a story named an address the capture doesn't have, 2 when a
case couldn't run.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import run_eval  # noqa: E402  (same folder; shares the case loading, upload and auth)

EVAL_DIR = Path(__file__).resolve().parent
CASES_DIR = EVAL_DIR / "cases"

# The analyst's own working capture (they asked for it to be left alone); a story run writes to it.
NEVER_RUN = {"2024-07-30-strrat"}

TOOLS = [
    "get_findings", "find_conversations", "traffic_over_time", "get_host", "who_held_address",
    "dns_lookups", "where_traffic_goes", "ids_alerts", "extracted_files", "check_filter",
    "count", "artifacts", "credentials",
]

NO_TOOLS = "no tools (two-phase chain)"

# An address, not part of a longer dotted number; a full stop after it ends the sentence.
# A network written as a CIDR ("10.8.15.0/24") is not an address the story claims.
IPV4 = re.compile(r"(?<!\d)(?<!\d\.)((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?!\d|\.\d|/\d)")


def http_post_json(url: str, body: dict, timeout: int = 60):
    req = urllib.request.Request(
        url, data=json.dumps(body).encode(), method="POST",
        headers={"Content-Type": "application/json", "Accept": "application/json", **run_eval.auth_headers()})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise run_eval.ApiError(f"HTTP {e.code} from {url}") from e
    except urllib.error.URLError as e:
        raise run_eval.ApiError(f"cannot reach {url} ({e.reason})") from e
    except (TimeoutError, json.JSONDecodeError) as e:
        raise run_eval.ApiError(f"bad or slow response from {url}: {e}") from e


def http_get_text(url: str, timeout: int = 600) -> str:
    req = urllib.request.Request(url, headers=run_eval.auth_headers())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as e:
        raise run_eval.ApiError(f"HTTP {e.code} from {url}") from e
    except urllib.error.URLError as e:
        raise run_eval.ApiError(f"cannot reach {url} ({e.reason})") from e
    except TimeoutError as e:
        raise run_eval.ApiError(f"slow response from {url}: {e}") from e


# ------------------------------------------------------------------------------------ the key
def key_facts(expected: dict) -> dict[str, list[str]]:
    """The key's values a story should name, by field."""
    out: dict[str, list[str]] = {}
    victim = expected.get("victim") or {}
    for f in ("ip", "mac", "hostname"):
        if victim.get(f):
            out[f"victim.{f}"] = [str(victim[f])]
    user = expected.get("user") or {}
    if user.get("account"):
        out["user.account"] = [str(user["account"])]
    malware = expected.get("malware") or {}
    if malware.get("family"):
        out["malware.family"] = [str(malware["family"])]
    c2 = [str(c["ip"]) for c in expected.get("c2") or [] if c.get("ip")]
    if c2:
        out["c2.ip"] = c2
    for f, a, b in (("lateral_movement", "client", "server"), ("kerberos_attack", "client", "kdc")):
        hosts = sorted({str(e[k]) for e in expected.get(f) or [] for k in (a, b) if e.get(k)})
        if hosts:
            out[f"{f}.hosts"] = hosts
    return out


def named(value: str, text: str) -> bool:
    v = value.lower()
    t = text.lower()
    if IPV4.fullmatch(value):
        return any(m.group(1) == value for m in IPV4.finditer(text))
    if re.fullmatch(r"[0-9a-f]{2}([:-][0-9a-f]{2}){5}", v):
        return re.sub(r"[:-]", "", v) in re.sub(r"[:-]", "", t)
    # A hostname by its machine label; a word by itself
    label = v.split(".")[0]
    return re.search(r"(?<![\w-])" + re.escape(label) + r"(?![\w-])", t) is not None


# ----------------------------------------------------------------------------------- the story
def story_text(story: dict) -> str:
    parts = [story.get("headline") or ""]
    for s in story.get("narrative") or []:
        parts += [s.get("title") or "", s.get("lede") or "", s.get("content") or ""]
        parts += [str(k) for k in s.get("keyFacts") or []]
    for h in story.get("highlights") or []:
        parts += [h.get("title") or "", h.get("description") or ""]
    for e in story.get("timeline") or []:
        parts += [e.get("title") or "", e.get("description") or ""]
    for h in story.get("agentHypotheses") or []:
        parts += [h.get("hypothesis") or "", h.get("evidence") or ""]
    return "\n".join(p for p in parts if p)


def capture_addresses(api_base: str, file_id: str) -> set[str]:
    """Every address the capture has: its conversations' ends (the CSV export) and what its DNS
    answers resolved names to. A story quoting a resolution isn't inventing the address."""
    text = http_get_text(f"{api_base}/conversations/{file_id}/export")
    out = set()
    for row in csv.DictReader(io.StringIO(text)):
        out.add(row.get("srcIp", ""))
        out.add(row.get("dstIp", ""))
    for server in run_eval.http_get_json(f"{api_base}/clusters/{file_id}/dns-servers") or []:
        ip = urllib.parse.quote(str(server.get("serverIp", "")), safe="")
        log = run_eval.http_get_json(f"{api_base}/clusters/{file_id}/dns/{ip}")
        for e in log.get("entries") or []:
            out.update(e.get("resolvedIps") or [])
    return out


def made_up(text: str, known: set[str]) -> list[str]:
    seen = {m.group(1) for m in IPV4.finditer(text)}
    # Not addresses a story means as hosts: wildcard, broadcast, and version-like dotted numbers.
    ignore = {"0.0.0.0", "255.255.255.255"}
    return sorted(a for a in seen - ignore if a not in known)


def write_story(api_base: str, file_id: str, without: list[str], timeout: int) -> tuple[dict, float]:
    body = {"withoutTools": without} if without else {}
    job = http_post_json(f"{api_base}/files/{file_id}/story-jobs", body)
    started = time.time()
    while time.time() - started < timeout:
        j = run_eval.http_get_json(f"{api_base}/ai-jobs/{job['id']}")
        if j.get("status") == "DONE":
            return j.get("result") or {}, time.time() - started
        if j.get("status") in ("FAILED", "CANCELLED"):
            # The code only: the message can carry the model server's address
            err = j.get("error") or {}
            raise run_eval.ApiError(f"story job {j.get('status')} ({err.get('errorCode') or 'no code'})")
        time.sleep(5)
    raise run_eval.ApiError(f"story did not finish within {timeout}s")


def score_run(story: dict, facts: dict[str, list[str]], known: set[str], seconds: float) -> dict:
    text = story_text(story)
    fields = {}
    for field, values in facts.items():
        hit = [v for v in values if named(v, text)]
        fields[field] = {"named": hit, "missed": [v for v in values if v not in hit]}
    all_values = [v for vs in facts.values() for v in vs]
    tools = defaultdict(lambda: {"calls": 0, "failed": 0, "surfaced": 0})
    for step in story.get("agentSteps") or []:
        t = tools[step.get("tool") or "?"]
        t["calls"] += 1
        if step.get("status") == "FAILED":
            t["failed"] += 1
        args, summary = step.get("arguments") or "", step.get("summary") or ""
        if any(named(v, summary) and not named(v, args) for v in all_values):
            t["surfaced"] += 1
    return {
        "seconds": round(seconds),
        "stopped": story.get("agentStopped"),
        "lookups": len(story.get("agentSteps") or []),
        "hypotheses": Counter(h.get("status") for h in story.get("agentHypotheses") or []),
        "facts": fields,
        "named": sum(len(f["named"]) for f in fields.values()),
        "of": len(all_values),
        "made_up": made_up(text, known),
        "tools": dict(tools),
    }


# ------------------------------------------------------------------------------------- running
def run(args) -> list[dict]:
    api = args.api_base.rstrip("/")
    only = set(filter(None, (args.cases or "").split(",")))
    ablate = TOOLS if args.ablate == "all" else [t for t in (args.ablate or "").split(",") if t]
    results = []
    for case_dir in sorted(p for p in CASES_DIR.iterdir() if p.is_dir()):
        if not (case_dir / "expected.yaml").is_file() or case_dir.name in NEVER_RUN:
            continue
        if only and case_dir.name not in only:
            continue
        expected, case = run_eval.load_case(case_dir)
        case_id = expected.get("case_id", case_dir.name)
        try:
            meta, in_progress = run_eval.find_file(api, case.get("pcap"))
            if not meta and args.upload_missing and not in_progress:
                p = run_eval.local_pcap(case.get("pcap"))
                if p:
                    print(f"[{case_id}] uploading {p.name} ...", file=sys.stderr)
                    meta = run_eval.upload_and_wait(api, p, case.get("sha256"))
            if not meta:
                results.append({"case_id": case_id, "status": "pcap_unavailable"})
                continue
            file_id = meta["fileId"]
            facts = key_facts(expected)
            known = capture_addresses(api, file_id)
            runs = {}
            plan = [("all tools", [])]
            if args.no_tools:
                plan.append((NO_TOOLS, ["*"]))  # every tool, whatever the backend has
            plan += [(f"without {t}", [t]) for t in ablate]
            for label, without in plan:
                print(f"[{case_id}] story, {label} ...", file=sys.stderr)
                story, secs = write_story(api, file_id, without, args.timeout)
                runs[label] = score_run(story, facts, known, secs)
            results.append({"case_id": case_id, "status": "scored", "runs": runs})
        except run_eval.ApiError as e:
            print(f"[{case_id}] ERROR -- {e}", file=sys.stderr)
            results.append({"case_id": case_id, "status": "error", "reason": str(e)})
    return results


def rescore(args) -> list[dict]:
    """Scores each case's saved story (the all-tools one: a trial isn't kept) again, with no new
    model time; the other runs keep their last results."""
    api = args.api_base.rstrip("/")
    prior = json.loads((args.out_dir / "agent-scorecard.json").read_text())["results"]
    for r in prior:
        if r["status"] != "scored" or "all tools" not in r["runs"]:
            continue
        expected, case = run_eval.load_case(CASES_DIR / r["case_id"])
        meta, _ = run_eval.find_file(api, case.get("pcap"))
        stories = run_eval.http_get_json(f"{api}/stories?fileId={meta['fileId']}")
        story = stories[0] if isinstance(stories, list) and stories else stories if isinstance(stories, dict) else None
        if not story:
            continue
        seconds = r["runs"]["all tools"]["seconds"]
        r["runs"]["all tools"] = score_run(story, key_facts(expected), capture_addresses(api, meta["fileId"]), seconds)
    return prior


def summarize(results: list[dict]) -> dict:
    scored = [r for r in results if r["status"] == "scored"]
    by_run = defaultdict(lambda: {"named": 0, "of": 0, "made_up": 0, "lookups": 0, "seconds": 0})
    tools = defaultdict(lambda: {"calls": 0, "failed": 0, "surfaced": 0})
    for r in scored:
        for label, run_ in r["runs"].items():
            s = by_run[label]
            s["named"] += run_["named"]
            s["of"] += run_["of"]
            s["made_up"] += len(run_["made_up"])
            s["lookups"] += run_["lookups"]
            s["seconds"] += run_["seconds"]
            if label == "all tools":
                for t, c in run_["tools"].items():
                    for k in c:
                        tools[t][k] += c[k]
    return {"cases": len(scored), "of": len(results), "runs": dict(by_run), "tools": dict(tools)}


def write_scorecard(results, summary, out_dir: Path):
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "agent-scorecard.json").write_text(json.dumps({"summary": summary, "results": results}, indent=2, default=dict))
    lines = ["# Story agent scorecard", "",
             "What the story's LLM investigation names against the published answer keys (#624). "
             "Regenerate with `python3 eval/run_agent_eval.py` (`--ablate all` for the per-tool runs).", "",
             f"- Cases run: **{summary['cases']}** of {summary['of']} (STRRAT is never run: it is the analyst's own capture)", ""]
    lines += ["## By run", "", "| Run | Key facts named | Made-up addresses | Lookups | Minutes |", "|---|---|---|---|---|"]
    base = summary["runs"].get("all tools")
    for label, s in summary["runs"].items():
        delta = ""
        if base and label != "all tools":
            d = s["named"] - base["named"]
            delta = f" ({'+' if d > 0 else ''}{d})" if d else " (same)"
        lines.append(f"| {label} | {s['named']} / {s['of']}{delta} | {s['made_up']} {'✅' if s['made_up'] == 0 else '❌'} "
                     f"| {s['lookups']} | {round(s['seconds'] / 60, 1)} |")
    unknown = sorted(set(summary["tools"]) - set(TOOLS))
    if unknown:
        lines += ["", f"⚠️ Tools the agent used that `TOOLS` doesn't list (so `--ablate all` skips them): "
                  f"{', '.join(unknown)}"]
    lines += ["", "## Tools, with all of them offered", "",
              "*Surfaced*: a lookup's summary named a key fact the model hadn't put in its arguments.", "",
              "| Tool | Calls | Failed | Surfaced a key fact |", "|---|---|---|---|"]
    for t in TOOLS + sorted(set(summary["tools"]) - set(TOOLS)):
        c = summary["tools"].get(t, {"calls": 0, "failed": 0, "surfaced": 0})
        lines.append(f"| `{t}` | {c['calls']} | {c['failed']} | {c['surfaced']} |")
    for r in results:
        lines += ["", f"## {r['case_id']}", ""]
        if r["status"] != "scored":
            lines.append(f"Not run: {r['status']} {r.get('reason', '')}".strip())
            continue
        for label, run_ in r["runs"].items():
            hyp = ", ".join(f"{n} {k.lower() if k else '?'}" for k, n in run_["hypotheses"].items()) or "none"
            lines.append(f"**{label}**: named {run_['named']} / {run_['of']}, {len(run_['made_up'])} made up"
                         f"{' (' + ', '.join(run_['made_up']) + ')' if run_['made_up'] else ''}; "
                         f"{run_['lookups']} lookups, stopped: {run_['stopped'] or ('n/a (two-phase chain)' if label == NO_TOOLS else 'answered')}; hypotheses: {hyp}; "
                         f"{run_['seconds']} s")
            missed = [f"{f}: {', '.join(v['missed'])}" for f, v in run_["facts"].items() if v["missed"]]
            if missed:
                lines.append(f"  - missed {'; '.join(missed)}")
    (out_dir / "agent-scorecard.md").write_text("\n".join(lines) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--api-base", default="http://localhost:8888/api/v1")
    ap.add_argument("--cases", help="comma-separated case ids (default: every case)")
    ap.add_argument("--ablate", help="'all', or comma-separated tool names to hold back, one run each")
    ap.add_argument("--no-tools", action="store_true",
                    help="also run each case with every tool held back: the two-phase chain, no agent")
    ap.add_argument("--upload-missing", action="store_true")
    ap.add_argument("--timeout", type=int, default=1800, help="seconds to wait for one story")
    ap.add_argument("--out-dir", type=Path, default=EVAL_DIR)
    ap.add_argument("--rescore", action="store_true",
                    help="score each case's saved all-tools story again, without writing new ones")
    args = ap.parse_args()
    results = rescore(args) if args.rescore else run(args)
    # The exit status is this run's: results kept from an older run don't decide it
    status = 2 if any(r["status"] != "scored" for r in results) else (
        1 if any(run_["made_up"] for r in results for run_ in r["runs"].values()) else 0)
    # A run of some cases updates those in the scorecard and keeps the others' last results.
    prior = args.out_dir / "agent-scorecard.json"
    if args.cases and prior.is_file() and not args.rescore:
        fresh = {r["case_id"] for r in results}
        kept = [r for r in json.loads(prior.read_text()).get("results", []) if r["case_id"] not in fresh]
        results = sorted(kept + results, key=lambda r: r["case_id"])
    summary = summarize(results)
    if summary["cases"]:
        write_scorecard(results, summary, args.out_dir)
    print(json.dumps(summary, indent=2, default=dict))
    return status


if __name__ == "__main__":
    sys.exit(main())
