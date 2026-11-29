#!/usr/bin/env python3
"""Runs backend/docker-entrypoint.sh and checks the limits it derives (#791).

scripts/check_memory_budget.py reads two percentages out of the script's text; this executes it.
The script's own arithmetic (integer division, the clamps, the cgroup-versus-APP_MEMORY_MB choice)
is what reaches the JVM, so that is what's checked: for a matrix of budgets and cgroup layouts, the
heap, upload cap, analysis timeout and JSON string cap the script passes to `java` must match the
documented formulas, written out again here independently.

gosu, chown and java are stubbed on PATH: gosu runs its command as the current user, chown does
nothing, and java prints the arguments it was given. A fake cgroup tree is passed through
TRACEPCAP_CGROUP_ROOT. Run: python3 scripts/test_docker_entrypoint.py
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ENTRYPOINT = ROOT / "backend" / "docker-entrypoint.sh"
MIB = 1024 * 1024


def expected(effective_mb: int, heap_percent: int = 50) -> dict:
    """The documented formulas, independent of the script."""
    timeout = min(max(effective_mb * 45 // 100, 300), 900)
    jackson_mb = min(max(effective_mb // 40, 8), 256)
    return {
        "heap_mb": effective_mb * heap_percent // 100,
        "upload": effective_mb * 16 // 100 * MIB,
        "timeout": timeout,
        "jackson": jackson_mb * MIB,
    }


def run(env_extra: dict, cgroup: dict | None):
    """Runs the entrypoint; returns (exit code, java's arguments, stderr)."""
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        bin_dir = tmp / "bin"
        bin_dir.mkdir()
        (bin_dir / "gosu").write_text('#!/bin/sh\nshift\nexec "$@"\n')
        (bin_dir / "chown").write_text("#!/bin/sh\nexit 0\n")
        (bin_dir / "java").write_text('#!/bin/sh\nfor a in "$@"; do echo "ARG $a"; done\n')
        for f in bin_dir.iterdir():
            f.chmod(0o755)
        cg = tmp / "cgroup"
        cg.mkdir()
        for rel, value in (cgroup or {}).items():
            path = cg / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(value + "\n")
        env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "LOG_DIR": str(tmp / "logs"),
            "TRACEPCAP_CGROUP_ROOT": str(cg),
            **env_extra,
        }
        p = subprocess.run(["sh", str(ENTRYPOINT)], env=env, capture_output=True, text=True, cwd=tmp)
        args = [line[4:] for line in p.stdout.splitlines() if line.startswith("ARG ")]
        return p.returncode, args, p.stderr


def prop(args, name):
    for a in args:
        if a.startswith(f"-D{name}="):
            value = a.split("=", 1)[1]
            try:
                return int(value)
            except ValueError:
                return f"not a number: {value!r}"  # reported as a mismatch, not a traceback
    return None


FAILURES = []


def check(label, cond, detail=""):
    if not cond:
        FAILURES.append(f"{label}: {detail}")


def case(label, app_mb, cgroup=None, effective_mb=None, heap_percent=None):
    env = {} if app_mb is None else {"APP_MEMORY_MB": str(app_mb)}
    app_mb = 2048 if app_mb is None else app_mb  # the script's default
    if heap_percent is not None:
        env["JVM_HEAP_PERCENT"] = str(heap_percent)
    code, args, err = run(env, cgroup)
    check(label, code == 0, f"exit {code}: {err.strip()}")
    if code != 0:
        return args
    eff = effective_mb if effective_mb is not None else app_mb
    want = expected(eff, heap_percent or 50)
    check(label, prop(args, "MAX_UPLOAD_SIZE_BYTES") == want["upload"],
          f"upload {prop(args, 'MAX_UPLOAD_SIZE_BYTES')} != {want['upload']}")
    check(label, prop(args, "ANALYSIS_TIMEOUT_SECONDS") == want["timeout"],
          f"timeout {prop(args, 'ANALYSIS_TIMEOUT_SECONDS')} != {want['timeout']}")
    check(label, prop(args, "JACKSON_MAX_STRING_LENGTH") == want["jackson"],
          f"json {prop(args, 'JACKSON_MAX_STRING_LENGTH')} != {want['jackson']}")
    check(label, "-XX:+ExitOnOutOfMemoryError" in args, "no ExitOnOutOfMemoryError")
    pct = heap_percent or 50
    if cgroup and effective_mb is not None:
        check(label, f"-XX:MaxRAMPercentage={pct}" in args and f"-XX:InitialRAMPercentage={pct}" in args,
              f"cgroup path should size the heap by percentage: {args}")
        check(label, not any(a.startswith("-Xmx") for a in args), "cgroup path must not set -Xmx")
    else:
        h = want["heap_mb"]
        check(label, f"-Xmx{h}m" in args and f"-Xms{h}m" in args, f"want -Xms/-Xmx {h}m, got {args}")
    return args


def main() -> int:
    if not ENTRYPOINT.exists():
        print(f"missing {ENTRYPOINT}")
        return 1
    # No container limit: APP_MEMORY_MB drives everything.
    for mb in (128, 512, 2048, 4096, 16384, 65536):
        case(f"no limit, APP_MEMORY_MB={mb}", mb)
    # The clamps at their edges, spelled out (a formula bug wouldn't hide behind the helper above).
    a = case("tiny budget clamps up", 128)
    check("tiny budget clamps up", prop(a, "ANALYSIS_TIMEOUT_SECONDS") == 300, "timeout floor 300")
    check("tiny budget clamps up", prop(a, "JACKSON_MAX_STRING_LENGTH") == 8 * MIB, "json floor 8 MiB")
    check("tiny budget clamps up", prop(a, "MAX_UPLOAD_SIZE_BYTES") == 20 * MIB, "upload 20 MiB at 128")
    a = case("huge budget clamps down", 65536)
    check("huge budget clamps down", prop(a, "ANALYSIS_TIMEOUT_SECONDS") == 900, "timeout ceiling 900")
    check("huge budget clamps down", prop(a, "JACKSON_MAX_STRING_LENGTH") == 256 * MIB, "json ceiling 256 MiB")
    a = case("default budget", 2048)
    check("default budget", prop(a, "MAX_UPLOAD_SIZE_BYTES") == 327 * MIB, "upload 327 MiB at 2048")
    check("default budget", prop(a, "ANALYSIS_TIMEOUT_SECONDS") == 900, "timeout 921 clamps to 900")
    # No APP_MEMORY_MB at all: the script's default, 2048.
    a = case("APP_MEMORY_MB unset", None)
    check("APP_MEMORY_MB unset", "-Xmx1024m" in a and prop(a, "MAX_UPLOAD_SIZE_BYTES") == 327 * MIB,
          "default budget 2048")
    # A Kubernetes "1G" limit is 10^9 bytes, not a whole number of MiB: truncated to 953 MB.
    case("cgroup v2, 10^9 bytes", 4096, {"memory.max": "1000000000"}, effective_mb=953)
    # Both cgroup files present: v2's memory.max is read first.
    case("cgroup v2 wins over v1", 4096,
         {"memory.max": str(1500 * MIB), "memory/memory.limit_in_bytes": str(3500 * MIB)}, effective_mb=1500)
    # A cgroup limit wins over APP_MEMORY_MB, below it or above it, v2 and v1.
    case("cgroup v2 below APP_MEMORY_MB", 2048, {"memory.max": str(1024 * MIB)}, effective_mb=1024)
    case("cgroup v2 above APP_MEMORY_MB", 2048, {"memory.max": str(8192 * MIB)}, effective_mb=8192)
    case("cgroup v1 limit", 2048, {"memory/memory.limit_in_bytes": str(3000 * MIB)}, effective_mb=3000)
    # "No limit" markers fall back to APP_MEMORY_MB.
    case("cgroup v2 max", 3072, {"memory.max": "max"})
    case("cgroup v1 sentinel", 3072, {"memory/memory.limit_in_bytes": "9223372036854771712"})
    case("cgroup v1 LONG_MAX", 3072, {"memory/memory.limit_in_bytes": "9223372036854775807"})
    # Another heap share.
    case("heap 40%", 4096, heap_percent=40)
    case("heap 40% under a cgroup limit", 4096, {"memory.max": str(2048 * MIB)}, effective_mb=2048,
         heap_percent=40)
    # Bad heap shares stop it before java runs.
    for bad in ("abc", "5", "95", ""):
        code, args, err = run({"APP_MEMORY_MB": "2048", "JVM_HEAP_PERCENT": bad}, None)
        if bad == "":
            # Empty means "unset" to ${VAR:-50}: the default applies.
            check("JVM_HEAP_PERCENT empty uses the default", code == 0 and "-Xmx1024m" in args, err)
        else:
            check(f"JVM_HEAP_PERCENT={bad!r} refused", code != 0 and not args and "FATAL" in err,
                  f"exit {code}, args {args}")

    if FAILURES:
        print("docker-entrypoint.sh derived the wrong limits:")
        for f in FAILURES:
            print("  -", f)
        return 1
    print("docker-entrypoint.sh limits OK (heap, upload, timeout, JSON string; cgroup v1/v2 and no limit)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
