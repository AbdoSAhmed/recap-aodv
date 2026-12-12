#!/usr/bin/env python3
"""RECAP-AODV metrics: the numbers the five scenarios need (contract section 12).

Reads the unified log (contract section 11, one JSON object per line) and
reports, per log file:

  * recovery time in ms  - restart event -> first successful DATA after
                           reconciliation finished (REJOIN_READY)
  * packets sent / delivered / lost - DATA packets in a packet-id range
  * per-message overhead - bytes of every MSG_SEND divided by DATA packets
                           delivered

Usage:
  python3 scripts/metrics.py                    # scans logs/ and results/
  python3 scripts/metrics.py logs/A.log
  python3 scripts/metrics.py results/ --dest E --packets 1-50
  python3 scripts/metrics.py logs/ --merge      # per-node logs as one run
  python3 scripts/metrics.py --out results/metrics.json

Exit codes: 0 = report written, 1 = no readable log found, 2 = bad arguments.
Missing numbers are reported as null with a note, never as zero.

Event vocabulary the script reads (the first group is fixed by the contract,
the rest is what the logger currently writes; both spellings are accepted so a
node that names an event differently still shows up):

  restart          BOOT / NODE_START / RESTART / BOOT_EPOCH
                   (a node's second boot event, or a REJOIN_ANNOUNCE, which
                   section 9 says is the first message after a restart)
  reconciled       REJOIN_READY  (section 9: DATA exchange starts after this)
  DATA sent        MSG_SEND with msg=DATA, or DATA_SEND / DATA_SENT
  DATA delivered   MSG_RECV with msg=DATA and result=OK at the destination,
                   or DATA_DELIVERED / DATA_RECV
  bytes on the wire MSG_SEND lines carrying one of: bytes, wire_bytes,
                   frame_bytes, datagram_bytes, size (top level or inside
                   "extra"). Without it overhead is reported as null.

Log files are written per node (logs/A.log ...) or merged into one file; both
work, because every line carries its own "node". A per-node log on its own can
only show the half of a transfer that node saw: use --merge to read a folder of
per-node logs as one run, or point the script at the merged scenario log that
the contract asks for in results/.
"""

import argparse
import glob
import json
import os
import re
import sys
from datetime import datetime, timezone

# Contract section 11, in order. A line missing any of these is counted.
CONTRACT_KEYS = [
    "ts", "node", "event", "peer", "msg", "packet_id", "tx",
    "sender_epoch", "expected_receiver_epoch", "current_epoch",
    "link_sequence", "result", "reason", "extra",
]

BOOT_EVENTS = {"BOOT", "NODE_START", "RESTART", "BOOT_EPOCH"}
RECONCILE_EVENTS = {"REJOIN_READY", "RECONCILE_READY"}
DATA_SEND_EVENTS = {"DATA_SEND", "DATA_SENT"}
DATA_RECV_EVENTS = {"DATA_DELIVERED", "DATA_RECV"}
BYTE_KEYS = ("bytes", "wire_bytes", "frame_bytes", "datagram_bytes", "size")
LOG_PATTERNS = ("*.log", "*.jsonl")
MAX_LOST_IDS = 20


# ---------------------------------------------------------------- reading ----

def read_log(path):
    """Return (rows, bad_lines, blank_lines) for one log file."""
    rows, bad, blank = [], 0, 0
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.strip()
            if not line:
                blank += 1
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            if isinstance(obj, dict):
                rows.append(obj)
            else:
                bad += 1
    return rows, bad, blank


def num(value):
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return int(value)
    return None


def event_of(row):
    value = row.get("event")
    return value if isinstance(value, str) else ""


def msg_of(row):
    value = row.get("msg")
    return value if isinstance(value, str) else ""


def node_of(row):
    value = row.get("node")
    return value if isinstance(value, str) else ""


def ordered(rows):
    return sorted(rows, key=lambda r: (num(r.get("ts")) is None, num(r.get("ts")) or 0))


def is_data_send(row):
    return event_of(row) in DATA_SEND_EVENTS or (
        event_of(row) == "MSG_SEND" and msg_of(row) == "DATA"
    )


def is_data_recv(row):
    if event_of(row) in DATA_RECV_EVENTS:
        return True
    return event_of(row) == "MSG_RECV" and msg_of(row) == "DATA" and row.get("result") == "OK"


def bytes_of(row):
    for key in BYTE_KEYS:
        value = num(row.get(key))
        if value is not None:
            return value
    extra = row.get("extra")
    if isinstance(extra, dict):
        for key in BYTE_KEYS:
            value = num(extra.get(key))
            if value is not None:
                return value
    return None


def packet_number(packet_id):
    found = re.findall(r"\d+", str(packet_id))
    return int(found[-1]) if found else None


# --------------------------------------------------------------- analysis ----

def find_restart(rows):
    """(node, ts, anchor) for the restart in this log, or (None, None, None)."""
    boots = {}
    for row in ordered(rows):
        if event_of(row) in BOOT_EVENTS:
            boots.setdefault(node_of(row), []).append(row)
    for node in sorted(boots):
        if len(boots[node]) >= 2:
            row = boots[node][1]
            return node, num(row.get("ts")), event_of(row)
    for row in ordered(rows):
        if event_of(row) == "REJOIN_ANNOUNCE" or (
            event_of(row) == "MSG_SEND" and msg_of(row) == "REJOIN_ANNOUNCE"
        ):
            return node_of(row), num(row.get("ts")), event_of(row)
    return None, None, None


def find_reconcile(rows, node, after_ts):
    """(ts, event, note) of reconciliation finishing, or (None, None, note)."""
    def scan(node_filter):
        for row in ordered(rows):
            event = event_of(row)
            message = msg_of(row)
            if event not in RECONCILE_EVENTS and message not in RECONCILE_EVENTS:
                continue
            ts = num(row.get("ts"))
            if after_ts is not None and ts is not None and ts < after_ts:
                continue
            if node_filter is not None and node_of(row) != node_filter:
                continue
            return ts, (event if event in RECONCILE_EVENTS else message)
        return None, None

    if node is not None:
        ts, event = scan(node)
        if ts is not None:
            return ts, event, None
        ts, event = scan(None)
        if ts is not None:
            return ts, event, "reconciliation found at another node, not %s" % node
        return None, None, "no REJOIN_READY event after the restart"
    ts, event = scan(None)
    if ts is not None:
        return ts, event, None
    return None, None, "no REJOIN_READY event found"


def first_data_after(rows, after_ts, dest):
    """(ts, node, note) of the first delivered DATA at or after after_ts."""
    def scan(dest_filter):
        for row in ordered(rows):
            if not is_data_recv(row):
                continue
            ts = num(row.get("ts"))
            if after_ts is not None and ts is not None and ts < after_ts:
                continue
            if dest_filter is not None and node_of(row) != dest_filter:
                continue
            return ts, node_of(row)
        return None, None

    if dest is not None:
        ts, node = scan(dest)
        if ts is not None:
            return ts, node, None
        ts, node = scan(None)
        if ts is not None:
            return ts, node, "first DATA arrived at %s, not at the destination %s" % (node, dest)
        return None, None, "no successful DATA after reconciliation"
    ts, node = scan(None)
    if ts is not None:
        return ts, node, None
    return None, None, "no successful DATA after reconciliation"


def packet_stats(rows, src, dest, packet_range):
    notes = []
    sent, delivered = {}, {}

    for row in rows:
        pid = row.get("packet_id")
        if not isinstance(pid, str) or pid in ("", "-"):
            continue
        if packet_range is not None:
            number = packet_number(pid)
            if number is None:
                continue
            if not (packet_range[0] <= number <= packet_range[1]):
                continue
        if is_data_send(row):
            if src is not None and node_of(row) != src:
                continue
            sent.setdefault(pid, 0)
            sent[pid] += 1
        elif is_data_recv(row):
            if dest is not None and node_of(row) != dest:
                continue
            delivered.setdefault(pid, 0)
            delivered[pid] += 1

    if not sent:
        notes.append("no DATA send event%s" % ("" if src is None else " at %s" % src))
    if not delivered:
        notes.append("no DATA delivery event%s" % ("" if dest is None else " at %s" % dest))

    lost = sorted(set(sent) - set(delivered))
    result = {
        "sent": len(sent),
        "delivered": len(delivered),
        "lost": len(lost),
        "lost_ids": lost[:MAX_LOST_IDS],
        "sent_ids": sorted(sent)[:MAX_LOST_IDS],
        "delivered_ids": sorted(delivered)[:MAX_LOST_IDS],
    }
    if len(lost) > MAX_LOST_IDS:
        notes.append("%d lost packet ids, first %d listed" % (len(lost), MAX_LOST_IDS))
    return result, notes


def overhead_stats(rows, delivered_count):
    total_bytes, sized, unsized = 0, 0, 0
    for row in rows:
        if event_of(row) != "MSG_SEND":
            continue
        value = bytes_of(row)
        if value is None:
            unsized += 1
            continue
        total_bytes += value
        sized += 1
    notes = []
    if unsized:
        notes.append("%d MSG_SEND lines carry no byte size (add extra.bytes)" % unsized)
    per_packet = None
    if sized == 0:
        notes.append("overhead: no MSG_SEND line carries a byte size")
    elif not delivered_count:
        notes.append("overhead: no delivered DATA packet to divide by")
    else:
        per_packet = round(total_bytes / float(delivered_count), 2)
    return {
        "bytes_sent": total_bytes if sized else None,
        "msg_send_lines_with_bytes": sized,
        "msg_send_lines_without_bytes": unsized,
        "packets_delivered": delivered_count,
        "bytes_per_delivered_packet": per_packet,
    }, notes


def analyse(path, rows, bad_lines, blank_lines, src, dest, packet_range):
    notes = []
    if not rows:
        notes.append("empty log: 0 readable lines (%d blank, %d unparsable)" % (blank_lines, bad_lines))

    missing = {}
    for row in rows:
        for key in CONTRACT_KEYS:
            if key not in row:
                missing[key] = missing.get(key, 0) + 1
    for key in sorted(missing):
        notes.append("field missing: %s on %d line(s)" % (key, missing[key]))

    nodes = sorted({node_of(r) for r in rows if node_of(r)})

    restart_node, restart_ts, restart_anchor = find_restart(rows)
    if restart_node is None:
        notes.append("no restart in this log (no second boot, no REJOIN_ANNOUNCE)")

    reconcile_ts = reconcile_event = None
    if restart_node is not None:
        reconcile_ts, reconcile_event, note = find_reconcile(rows, restart_node, restart_ts)
        if note:
            notes.append(note)

    recovery_ms = None
    first_data_ts = first_data_node = None
    if restart_ts is not None and reconcile_ts is not None:
        first_data_ts, first_data_node, note = first_data_after(rows, reconcile_ts, dest)
        if note:
            notes.append(note)
        if first_data_ts is not None:
            recovery_ms = first_data_ts - restart_ts

    packets, packet_notes = packet_stats(rows, src, dest, packet_range)
    notes.extend(packet_notes)
    overhead, overhead_notes = overhead_stats(rows, packets["delivered"])
    notes.extend(overhead_notes)

    return {
        "file": path,
        "src": src,
        "dest": dest,
        "lines": len(rows) + bad_lines + blank_lines,
        "readable_lines": len(rows),
        "bad_lines": bad_lines,
        "blank_lines": blank_lines,
        "nodes": nodes,
        "missing_fields": missing,
        "restart": {"node": restart_node, "ts": restart_ts, "anchor": restart_anchor},
        "reconciled": {"event": reconcile_event, "ts": reconcile_ts},
        "recovery_ms": recovery_ms,
        "first_data": {"ts": first_data_ts, "node": first_data_node},
        "packets": packets,
        "overhead": overhead,
        "notes": notes,
    }


# ----------------------------------------------------------------- output ----

def short(path, width=28):
    if len(path) <= width:
        return path
    return "..." + path[-(width - 3):]


def print_table(reports, src, dest, packet_range):
    header = "%-30s %6s %4s %11s %5s %6s %5s %9s" % (
        "log", "lines", "bad", "recovery_ms", "sent", "deliv", "lost", "B/packet")
    print("")
    print("RECAP-AODV metrics   src=%s  dest=%s  packets=%s" % (
        src or "(any)", dest or "(any)", format_range(packet_range)))
    print(header)
    print("-" * len(header))
    for rep in reports:
        print("%-30s %6d %4d %11s %5d %6d %5d %9s" % (
            short(rep["file"]),
            rep["lines"],
            rep["bad_lines"],
            rep["recovery_ms"] if rep["recovery_ms"] is not None else "n/a",
            rep["packets"]["sent"],
            rep["packets"]["delivered"],
            rep["packets"]["lost"],
            rep["overhead"]["bytes_per_delivered_packet"]
            if rep["overhead"]["bytes_per_delivered_packet"] is not None else "n/a",
        ))
    print("")
    for rep in reports:
        if not rep["notes"]:
            continue
        print("%s:" % rep["file"])
        for note in rep["notes"]:
            print("  - %s" % note)
    print("")


def format_range(packet_range):
    if packet_range is None:
        return "all"
    if packet_range[0] == packet_range[1]:
        return str(packet_range[0])
    return "%d-%d" % packet_range


def parse_range(text):
    if not text:
        return None
    match = re.fullmatch(r"\s*(\d+)\s*(?:-\s*(\d+)\s*)?", text)
    if not match:
        raise argparse.ArgumentTypeError("packet range must look like 12 or 1-50")
    low = int(match.group(1))
    high = int(match.group(2)) if match.group(2) else low
    if high < low:
        raise argparse.ArgumentTypeError("packet range start is after its end")
    return (low, high)


def collect_files(paths, root):
    files = []
    if not paths:
        for folder in ("logs", "results"):
            base = os.path.join(root, folder)
            if not os.path.isdir(base):
                continue
            for pattern in LOG_PATTERNS:
                files.extend(glob.glob(os.path.join(base, pattern)))
    else:
        for path in paths:
            if os.path.isdir(path):
                for pattern in LOG_PATTERNS:
                    files.extend(glob.glob(os.path.join(path, pattern)))
            elif os.path.isfile(path):
                files.append(path)
            else:
                print("no such file or directory: %s" % path, file=sys.stderr)
    return sorted(set(files))


def main(argv):
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    parser = argparse.ArgumentParser(
        description="Compute RECAP-AODV scenario numbers from the unified log.")
    parser.add_argument("paths", nargs="*",
                        help="log files or folders; default: logs/ and results/")
    parser.add_argument("--src", help="node that originates DATA (default: lowest node letter in the log)")
    parser.add_argument("--dest", help="node that receives DATA (default: highest node letter in the log)")
    parser.add_argument("--packets", type=parse_range, default=None,
                        help="packet-id range to count, e.g. 1-50 (default: all)")
    parser.add_argument("--out", default=os.path.join(root, "results", "metrics.json"),
                        help="where to write the machine-readable JSON (default: results/metrics.json)")
    parser.add_argument("--quiet", action="store_true", help="write the JSON only, no table")
    parser.add_argument("--merge", action="store_true",
                        help="treat all the given files as one run (per-node logs of one scenario)")
    args = parser.parse_args(argv)

    files = collect_files(args.paths, root)
    if not files:
        print("no log files found. Put the scenario logs in logs/ or results/ "
              "(*.log or *.jsonl), or pass a path.", file=sys.stderr)
        return 1

    reports = []
    if args.merge:
        rows, bad, blank = [], 0, 0
        for path in files:
            file_rows, file_bad, file_blank = read_log(path)
            rows.extend(file_rows)
            bad += file_bad
            blank += file_blank
        nodes = sorted({node_of(r) for r in rows if node_of(r)})
        src = args.src or (nodes[0] if nodes else None)
        dest = args.dest or (nodes[-1] if nodes else None)
        report = analyse("merged: %d files" % len(files), rows, bad, blank, src, dest, args.packets)
        report["sources"] = files
        reports.append(report)
    else:
        for path in files:
            rows, bad, blank = read_log(path)
            nodes = sorted({node_of(r) for r in rows if node_of(r)})
            src = args.src or (nodes[0] if nodes else None)
            dest = args.dest or (nodes[-1] if nodes else None)
            report = analyse(path, rows, bad, blank, src, dest, args.packets)
            if len(files) > 1 and report["packets"]["sent"] and not report["packets"]["delivered"]:
                report["notes"].append(
                    "this node sent DATA but nothing arrived here: it is one node's "
                    "half of the run, use --merge or the merged log in results/")
            reports.append(report)

    document = {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "config": {
            "src": args.src,
            "dest": args.dest,
            "packet_range": list(args.packets) if args.packets else None,
            "contract": "RECAP-AODV MVP, section 11 log, section 12 numbers",
        },
        "files": [os.path.relpath(r["file"], root) if os.path.isabs(r["file"]) else r["file"]
                  for r in reports],
        "merged": bool(args.merge),
        "scenarios": reports,
    }

    out_dir = os.path.dirname(os.path.abspath(args.out))
    if out_dir:
        os.makedirs(out_dir, exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as handle:
        json.dump(document, handle, indent=2, ensure_ascii=False)
        handle.write("\n")

    if not args.quiet:
        print_table(reports, args.src, args.dest, args.packets)
        shown = os.path.abspath(args.out)
        if shown.startswith(root + os.sep):
            shown = os.path.relpath(shown, root)
        print("JSON written to %s" % shown)
        print("")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
