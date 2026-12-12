#!/usr/bin/env python3
"""run_all.py — يشغّل السيناريوهات الخمسة بالترتيب ويطبع سطر واحد لكل واحد.

Usage:
  python3 tests/scenarios/run_all.py              # الخمسة بالترتيب
  python3 tests/scenarios/run_all.py s2 s4        # بعضهم بس
  python3 tests/scenarios/run_all.py --stop-on-fail

Exit code: 0 لو كل السيناريوهات نجحت، 1 لو واحد فشل، 2 لو الكود لسه مش موجود.

Each scenario writes results/sN.json, results/sN.txt and results/sN_*.log.
"""

import json
import subprocess
import sys
import time
from pathlib import Path

SCENARIOS = [
    ("s1", "s1_baseline.py"),
    ("s2", "s2_restart_during_traffic.py"),
    ("s3", "s3_restart_with_alternate.py"),
    ("s4", "s4_replay_old_generation.py"),
    ("s5", "s5_forged_epoch.py"),
]


def read_verdict(root, sid):
    path = root / "results" / ("%s.json" % sid)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            return json.load(handle).get("verdict")
    except (OSError, json.JSONDecodeError):
        return None


def last_line(text):
    lines = [line for line in (text or "").strip().splitlines() if line.strip()]
    return lines[-1] if lines else ""


def main(argv):
    root = Path(__file__).resolve().parents[2]
    folder = Path(__file__).resolve().parent
    stop_on_fail = "--stop-on-fail" in argv
    wanted = [arg for arg in argv if not arg.startswith("-")]
    todo = [(sid, script) for sid, script in SCENARIOS if not wanted or sid in wanted]

    print("RECAP-AODV — %d سيناريو، بالترتيب" % len(todo))
    print("")
    results, worst = [], 0
    for sid, script in todo:
        started = time.time()
        proc = subprocess.run([sys.executable, str(folder / script)],
                              cwd=str(root), capture_output=True, text=True)
        verdict = read_verdict(root, sid)
        line = last_line(proc.stdout)
        if not line:
            line = "FAIL %s: السيناريو خرج بـ %d ومطبعش نتيجة — %s" % (
                sid, proc.returncode, last_line(proc.stderr) or "مفيش output")
        print("%s   (%.1f ثانية)" % (line, time.time() - started))
        results.append((sid, verdict, proc.returncode))
        if proc.returncode != 0:
            worst = max(worst, 2 if verdict == "MISSING_PREREQUISITES" else 1)
            if stop_on_fail:
                print("")
                print("وقفت عند %s (--stop-on-fail)" % sid)
                break

    passed = [sid for sid, verdict, _ in results if verdict == "PASS"]
    print("")
    print("الخلاصة: %d من %d نجحوا%s" % (
        len(passed), len(todo),
        (" — " + ", ".join(sid for sid, verdict, _ in results if verdict != "PASS")) if len(passed) != len(todo) else ""))
    print("الأرقام والفحوصات في results/sN.txt و results/sN.json، واللوج المجمّع في results/sN_*.log")
    return worst


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
