#!/usr/bin/env python3
"""Shared vocabulary gate (#733, #734).

Some concepts are defined once or they drift. "Is this address local" had five
implementations that disagreed about link-local and about null; "how big is this in
bytes" had nine, two of which rendered "1.0 undefined" past their last unit. Each was
individually reasonable, and nothing compared them.

You cannot mechanically detect "these two functions mean the same thing". But these
concepts are built from a small closed vocabulary of magic literals, and *that* is
checkable: the rule is not "do not duplicate logic", it is "these literals live in one
file". Two rounds of manual searching missed the two formatters named formatFileSize
rather than formatBytes; this check found them immediately.

EXEMPTIONS MAY ONLY SHRINK. Each entry is a known duplicate with an issue attached, not
a permanent carve-out. Adding one is how this check stops working.

Usage: python3 scripts/check_shared_vocabulary.py [--root .]
Exit 0 clean, 1 on a violation.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

# --- rules -----------------------------------------------------------------

RULES = [
    {
        "name": "private/link-local address ranges",
        "why": "five implementations disagreed about fe80::/10 and about null (#694, #733)",
        "owner": "backend common/net/IpLocality.java, frontend utils/ipClassification.ts",
        # A *prefix constant* — the literal ends at the dot, which is what a range test
        # looks like. A sample address such as '192.168.1.42' keeps going and is not a
        # definition of anything.
        "pattern": re.compile(
            r"""(?x)
            (?: ["'] (?: 10\. | 192\.168\. | 172\.(?:16|31)\. | 127\. | 169\.254\. ) ["'] )
            | (?: ["'] (?: fe80 | fc00 | fd00 ) [:.]? ["'] )
            | (?: ["'] (?: fe80 | fc00 | fd00 ) ::/\d+ ["'] )   # the range written as a CIDR
            | (?: 10\\\. \s*\| | 192\\\.168 | 169\\\.254 )   # the same list inside a regex literal
            """
        ),
        "owners": {
            "backend/src/main/java/com/tracepcap/common/net/IpLocality.java",
            "frontend/src/utils/ipClassification.ts",
        },
        "exempt": {
        },
    },
    {
        "name": "unspecified and broadcast address literals",
        "why": "nine hand-written 'is this a real host' checks disagreed on broadcast,"
        " multicast and :: (#1339)",
        "owner": "backend common/net/IpLocality.java (isUnspecified, isHostAddress, isAssigned),"
        " frontend utils/ipClassification.ts",
        # Not "::" alone: it's also a separator in cache keys.
        "pattern": re.compile(r"""["'](?:0\.0\.0\.0|255\.255\.255\.255)["']"""),
        "owners": {
            "backend/src/main/java/com/tracepcap/common/net/IpLocality.java",
            "frontend/src/utils/ipClassification.ts",
        },
        "exempt": set(),
    },
    {
        "name": "byte-size unit ladder",
        "why": "nine implementations, two of which rendered '1.0 undefined' past GB (#733)",
        "owner": "frontend utils/formatters, backend common/text/Humanize.java",
        # Two adjacent rungs, not one unit: 'GB' alone is also a country code, and
        # matching it flagged a country-code map on the first run.
        "pattern": re.compile(r"""["']KB["']\s*,\s*["']MB["']"""),
        "owners": {
            "frontend/src/utils/formatters/index.ts",
            "backend/src/main/java/com/tracepcap/common/text/Humanize.java",
        },
        "exempt": set(),
    },
    {
        "name": "fractional byte-size format",
        "why": "seven backend formatters disagreed on base 1000 vs 1024: the PDF said"
        " 1.9 MB where the answers said 2.0 MB (#1340)",
        "owner": "backend common/text/Humanize.java",
        # A size written with decimals ("%.1f MB") is a formatter; a whole-MB limit
        # in a message ("%d MB") is not.
        "pattern": re.compile(r"""%\.\d+f\s?(?:KB|MB|GB|TB)\b"""),
        "owners": {"backend/src/main/java/com/tracepcap/common/text/Humanize.java"},
        "exempt": set(),
    },
    {
        "name": "duration unit ladder",
        "why": "five backend formatters wrote the same span as '2 h 5 min', '2 h' or"
        " '2.1 h' (#1340)",
        "owner": "backend common/text/Humanize.java, frontend utils/formatters",
        # The unit literal a ladder returns: '+ " min"', '+ " h"'.
        "pattern": re.compile(r"""\+\s*["'] (?:min|h)["']"""),
        "owners": {
            "backend/src/main/java/com/tracepcap/common/text/Humanize.java",
            "frontend/src/utils/formatters/index.ts",
        },
        "exempt": set(),
    },
]

RULES.append({
    "name": "tshark boolean read as \"1\"",
    "why": "tshark 3.x writes booleans as 1/0 and 4.x as True/False: comparing a field with \"1\""
    " read every TCP flag as unset on a newer tshark (#1357)",
    "owner": "backend common/net/TsharkFields.isTrue",
    # A tshark row cell compared with "1": "1".equals(f[...]) or f[...].equals("1").
    "pattern": re.compile(r"""["']1["']\.equals\(\s*f\[|\bf\[[^\]]+\]\.equals\(\s*["']1["']"""),
    "owners": {"backend/src/main/java/com/tracepcap/common/net/TsharkFields.java"},
    "exempt": set(),
})

RULES.append({
    "name": "address and port joined by hand",
    "why": "\"fd00::1:443\" reads as one IPv6 address: IPv6 needs brackets, [fd00::1]:443 (#1357)",
    "owner": "backend common/net/Endpoints.of",
    # Java "+ \":\" + port", a TS template "${ip}:${port}", or a hand-written "]:" bracket.
    "pattern": re.compile(
        r"""\+\s*":"\s*\+\s*[\w.()]*[pP]ort\b|["'`]\]:|\$\{[^}]*\}:\$\{[^}]*[pP]ort[^}]*\}"""
    ),
    "owners": {
        "backend/src/main/java/com/tracepcap/common/net/Endpoints.java",
        "frontend/src/utils/formatters/index.ts",
    },
    "exempt": {
        # Keys, not text for people: compared for equality within one parse, never displayed.
        "backend/src/main/java/com/tracepcap/analysis/service/TcpHandshake.java",
        "backend/src/main/java/com/tracepcap/story/service/StoryAggregatesService.java",
        "backend/src/main/java/com/tracepcap/common/net/FlowKey.java",  # every flow key (#426)
    },
})

RULES.append({
    "name": "a key list split into batches by hand",
    "why": "a 200k-address IN ran the analysis out of heap and past Postgres's 65,535 bind"
    " parameters; the batching lives in one place so the limit is set once (#1374)",
    "owner": "backend common/db/InBatches.of",
    # The loop's slice: subList(i, Math.min(...)). A top-N cut, subList(0, Math.min(...)), isn't one.
    "pattern": re.compile(r"""subList\(\s*[A-Za-z_]\w*\s*,\s*Math\.min\("""),
    "owners": {"backend/src/main/java/com/tracepcap/common/db/InBatches.java"},
    "exempt": set(),
})

RULES.append({
    "name": "a time formatted for people by hand",
    "why": "times are shown on the clock each person picks in Settings (#1403); a component"
    " formatting its own reads the browser's zone and disagrees with the rest of the page",
    "owner": "frontend utils/formatters/time.ts (formatDateTime, formatDate, formatClock)",
    # Date methods that read the browser's zone, and toLocaleString with a date locale/options.
    "pattern": re.compile(
        r"""\.toLocale(?:Date|Time)String\(|\.toDateString\(\)"""
        r"""|\.get(?:FullYear|Month|Date|Hours|Minutes|Seconds)\(\)"""
        r"""|\.toLocaleString\(\s*(?:undefined|\[\]|['"]en-GB['"])"""
        # A Date made and formatted in one go: new Date(x).toLocaleString(), with or without args.
        r"""|\bDate\([^;]*\)\.toLocaleString\("""
    ),
    "owners": {"frontend/src/utils/formatters/time.ts"},
    "exempt": set(),
    "dirs": ["frontend/src"],
})

RULES.append({
    "name": "an ATT&CK tactic id written out",
    "why": "the 14 tactics and an alert's tags have one owner, so the categories, the alerts and the"
    " checks can't disagree about which id is which tactic (#1477)",
    "owner": "backend common/attack/AttackMatrix (its constants; knowledge.spi.Category uses them)",
    "pattern": re.compile(r"""["']TA00\d\d["']"""),
    "owners": {"backend/src/main/java/com/tracepcap/common/attack/AttackMatrix.java"},
    "exempt": set(),
    "dirs": ["backend/src/main/java"],
})

RULES.append({
    "name": "a provider brand list (VPN, CDN, hosting, ISP)",
    "why": "\"is this a CDN\" had a private brand list in the data-transfer question; a second copy"
    " would drift from it and disagree about which destinations are ordinary (#295)",
    "owner": "backend common/net/OrgKind (classify, isCdn)",
    # Brands only a provider list would spell out as a string literal.
    "pattern": re.compile(
        r"""["'](?:cloudfront|edgecast|limelight|digitalocean|hetzner|leaseweb|nordvpn|mullvad"""
        r"""|expressvpn|surfshark)["']""",
        re.IGNORECASE,
    ),
    "owners": {"backend/src/main/java/com/tracepcap/common/net/OrgKind.java"},
    "exempt": set(),
    "dirs": ["backend/src/main/java"],
})

RULES.append({
    "name": "a stored IDS alert label parsed by hand",
    "why": "the map, the traffic groups and the knowledge board must agree on which Suricata alerts"
    " are risks; a private parse of the label's severity drifts from the others (#452)",
    "owner": "backend analysis/spi/IdsAlertLookup (levelOf, isRisk, sidOf), frontend utils/idsAlerts.ts",
    # The label's severity field, read anywhere but its owners (comments aren't scanned).
    "pattern": re.compile(r"sev:"),
    "owners": {
        "backend/src/main/java/com/tracepcap/analysis/spi/IdsAlertLookup.java",
        "frontend/src/utils/idsAlerts.ts",
        # The writer: it renders the label in the first place.
        "backend/src/main/java/com/tracepcap/analysis/service/SuricataService.java",
    },
    "exempt": set(),
})

SCAN_DIRS = ["backend/src/main/java", "frontend/src"]
SCAN_SUFFIXES = {".java", ".ts", ".tsx"}

# Comments carry these literals as examples ("e.g. 10.0.1.0/24") and are not definitions.
COMMENT = re.compile(r"^\s*(//|/\*|\*|#)")


def scan(root: Path) -> list[str]:
    failures = []
    for rule in RULES:
        for scan_dir in rule.get("dirs", SCAN_DIRS):
            base = root / scan_dir
            if not base.exists():
                continue
            for path in sorted(base.rglob("*")):
                if path.suffix not in SCAN_SUFFIXES or not path.is_file():
                    continue
                rel = path.relative_to(root).as_posix()
                if "__tests__" in rel or rel.endswith("Test.java") or ".test." in rel:
                    continue
                if rel in rule["owners"] or rel in rule["exempt"]:
                    continue
                try:
                    lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
                except OSError:
                    continue
                for n, line in enumerate(lines, 1):
                    if COMMENT.match(line):
                        continue
                    if rule["pattern"].search(line):
                        failures.append(
                            f"{rel}:{n}: {rule['name']} outside {rule['owner']}\n"
                            f"    {line.strip()[:100]}\n"
                            f"    why this is gated: {rule['why']}"
                        )
    return failures


# A tshark pass that asks for an IPv4 address field and not its IPv6 twin drops every IPv6
# packet silently: six passes did (#1357). A file naming "ip.src" / "ip.dst" must name its twin
# "ipv6.src" / "ipv6.dst" too, or build every tshark command it runs with
# common/net/TsharkFields (command / withIpv6), which adds the twins.
IPV4_FIELD = re.compile(r"""["']ip\.(src|dst)["']""")
TSHARK = re.compile(r"""["']tshark["']""")
WITH_TWINS = re.compile(r"""TsharkFields\.(?:command|withIpv6)\(""")


def scan_ipv4_only_fields(root: Path) -> list[str]:
    failures = []
    base = root / "backend/src/main/java"
    for path in sorted(base.rglob("*.java")) if base.exists() else []:
        if path.name == "TsharkFields.java":
            continue
        text = "\n".join(
            l for l in path.read_text(encoding="utf-8", errors="replace").splitlines() if not COMMENT.match(l)
        )
        def lacks_twin(chunk: str) -> list[str]:
            return [m for m in sorted(set(IPV4_FIELD.findall(chunk)))
                    if not re.search(rf"""["']ipv6\.{m}["']""", chunk)]

        missing = set()
        # (a) a tshark command naming ip.src inline, without its twin, not built by the helper
        for t in TSHARK.finditer(text):
            end = text.find(";", t.end())
            statement = text[t.start(): end if end >= 0 else len(text)]
            # Built by the helper: TsharkFields.command(FIELDS, "tshark", ...) in this statement.
            start = max(text.rfind(";", 0, t.start()), text.rfind("{", 0, t.start()), text.rfind("}", 0, t.start()))
            if WITH_TWINS.search(text[start + 1: t.start()]):
                continue
            missing.update(lacks_twin(statement))
        # (b) a file naming ip.src (say, in a field-list constant) that never adds the twins
        if not WITH_TWINS.search(text):
            missing.update(lacks_twin(text))
        missing = sorted(missing)
        if not missing:
            continue
        rel = path.relative_to(root).as_posix()
        for m in missing:
            failures.append(
                f"{rel}: asks tshark for ip.{m} but not ipv6.{m}\n"
                f"    build the command with common/net/TsharkFields (command/withIpv6, then fold),\n"
                f"    or read ipv6.{m} yourself\n"
                f"    why this is gated: six tshark passes silently dropped every IPv6 packet (#1357)"
            )
    return failures


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=".")
    args = ap.parse_args()
    root = Path(args.root).resolve()

    failures = scan(root)
    ipv4_only = scan_ipv4_only_fields(root)
    if ipv4_only:
        print("tshark passes that read IPv4 addresses only:\n")
        for f in ipv4_only:
            print(f"  {f}\n")
        if not failures:
            return 1
    if failures:
        print("Shared vocabulary defined outside its owning module:\n")
        for f in failures:
            print(f"  {f}\n")
        print(
            "Depend on the owning module instead of redefining the concept. If the\n"
            "concept genuinely differs, say so at the call site and name it for the\n"
            "question it answers, not the shape it tests."
        )
        return 1

    exempt = sum(len(r["exempt"]) for r in RULES)
    print(f"Shared vocabulary OK ({exempt} exemption(s) outstanding — these may only shrink).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
