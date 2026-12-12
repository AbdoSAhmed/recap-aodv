#!/usr/bin/env python3
"""Shared plumbing for the five RECAP-AODV scenarios (contract sections 4, 7, 12).

Owner: Rwda. Every scenario file (s1..s5) uses this module so the five of them
start nodes, read logs, call scripts/metrics.py and write results the same way.

What a scenario gets from here:

  * the topology from contract section 4 (ports, neighbours, source and
    destination) and the timing constants from section 7, in one place;
  * a preflight that refuses to run with a clear message when ./build/recap_node
    or config/node_A.json ... node_E.json is missing, instead of a traceback;
  * node process control (start, wait for readiness, kill -9, restart, stop);
  * a reader for the unified log (section 11) that tolerates interleaved nodes;
  * a frame builder/injector for the two scenarios that need one packet put on
    the wire by hand (section 5 frame format, section 6 message fields);
  * metrics.py as a subprocess, plus results/sN.json, results/sN.txt and the
    merged per-scenario log in results/.

Nothing here modifies another member's source file, and nothing leaves
localhost: the nodes and the injector only use 127.0.0.1.
"""

import contextlib
import hmac as hmaclib
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path

# ---------------------------------------------------------------------------
# Contract section 4: the topology. One machine, 127.0.0.1, five processes.
# ---------------------------------------------------------------------------

NODES = ("A", "B", "C", "D", "E")
PORTS = {"A": 5001, "B": 5002, "C": 5003, "D": 5004, "E": 5005}
NEIGHBORS = {
    "A": ("B", "C"),
    "B": ("A", "E"),
    "C": ("A", "D"),
    "D": ("C", "E"),
    "E": ("B", "D"),
}
SOURCE = "A"
DEST = "E"
PRIMARY_PATH = ("A", "B", "E")
ALTERNATE_PATH = ("A", "C", "D", "E")

# Contract section 7: the frozen constants. Never re-typed in a scenario file.
CONSTANTS = {
    "HELLO_INTERVAL_MS": 1000,
    "NEIGHBOR_TIMEOUT_MS": 3000,
    "RECONCILE_STEP_MS": 1000,
    "RECONCILE_ATTEMPTS": 5,
    "ROUTE_LIFETIME_MS": 30000,
    "RREQ_TTL": 8,
    "RREP_WAIT_MS": 2000,
    "RREQ_RETRIES": 2,
    "REQUEST_CACHE_MS": 10000,
    "RERR_RETRY_MS": (500, 1000, 2000),
    "REPLAY_WINDOW": 64,
    "MAX_DATAGRAM_BYTES": 1400,
    "DEST_SEQ_STEP": 1,
    "BOOT_EPOCH_START": 1,
}

# Contract section 11: the log line, in order. A line missing a key is counted.
LOG_KEYS = (
    "ts", "node", "event", "peer", "msg", "packet_id", "tx",
    "sender_epoch", "expected_receiver_epoch", "current_epoch",
    "link_sequence", "result", "reason", "extra",
)

# The frozen event and message names (docs/DECISIONS.md, 2026-12-12).
EV_BOOT = "BOOT"
EV_SEND = "MSG_SEND"
EV_RECV = "MSG_RECV"
EV_DROP = "MSG_DROP"
EV_RETRY = "RETRY_PENDING"
REJOIN_HANDSHAKE = (
    "REJOIN_ANNOUNCE", "CHALLENGE", "EPOCH_PROOF", "REJOIN_ACK",
    "REJOIN_CONFIRM", "REJOIN_READY",
)

# Harness waits. These are how long the test waits for the team's code, not
# protocol numbers: they are deliberately generous multiples of section 7.
READY_TIMEOUT_S = 3 * CONSTANTS["NEIGHBOR_TIMEOUT_MS"] / 1000.0 + 6.0   # 15 s
DATA_TIMEOUT_S = 40.0
RECOVERY_TIMEOUT_S = 20.0
STOP_GRACE_S = 3.0
RESTART_DELAY_S = 1.0          # contract section 12, scenario 2: "بعد ثانية"
POLL_S = 0.1

# Scenario traffic. A test parameter, not a protocol constant.
EXPECTED_PACKETS = 50
PACKET_RANGE = "1-50"

# Section 5 frame format. One ambiguity: does the HMAC cover the 0x1F separator
# as well as the JSON prefix? "على كل ما قبله" reads as everything before the
# MAC, so the separator is included; flip this if the nodes disagree (a wrong
# guess shows up as reason=HMAC_FAIL on every injected packet).
MAC_COVERS_SEPARATOR = True
# Where a DATA frame carries the epoch. Section 6 shows boot_epoch on HELLO,
# REJOIN_ANNOUNCE, EPOCH_PROOF, REJOIN_ACK and REJOIN_CONFIRM, so that is the
# spelling used here; a node that uses another name answers HMAC_FAIL/REPLAY.
FRAME_EPOCH_FIELD = "boot_epoch"

EXIT_PASS, EXIT_FAIL, EXIT_PREREQ = 0, 1, 2


class PrereqError(Exception):
    """Something the harness cannot work around is missing (binary, configs)."""


class WaitTimeout(Exception):
    """The team's code did not reach the expected state in time."""


# ---------------------------------------------------------------------------
# Paths and configuration
# ---------------------------------------------------------------------------

def repo_root():
    return Path(__file__).resolve().parents[2]


def binary_path(root):
    return root / "build" / "recap_node"


def config_path(root, node):
    return root / "config" / ("node_%s.json" % node)


def rel(root, path):
    try:
        return str(Path(path).resolve().relative_to(Path(root).resolve()))
    except ValueError:
        return str(path)


def load_config(root, node):
    path = config_path(root, node)
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        raise PrereqError("config/node_%s.json مش موجود" % node)
    except json.JSONDecodeError as exc:
        raise PrereqError("config/node_%s.json مش JSON صالح: %s" % (node, exc))
    if not isinstance(data, dict):
        raise PrereqError("config/node_%s.json لازم يكون object" % node)
    return data


def log_path_of(root, node, config):
    value = config.get("log_path") or ("logs/%s.log" % node)
    path = Path(value)
    return path if path.is_absolute() else root / path


def state_paths_of(root, node, config):
    out = {}
    for key in ("boot_epoch_file", "own_dest_seq_file", "peer_epoch_file"):
        value = config.get(key)
        if not isinstance(value, str) or not value:
            continue
        path = Path(value)
        out[key] = path if path.is_absolute() else root / path
    return out


OWNERS = {
    "binary": "البناء عند عبدالله (CMakeLists.txt و src/main.cpp و src/node.cpp — جدول القسم 2)",
    "config": "ملفات الإعداد في مجلد config/ (قسم 3)؛ جدول القسم 2 مش مسمّي مالك ليها، محتاجة تتحدد",
    "hmac": "secrets/ مش في Git (.gitignore)، فالمفتاح لازم يتولّد محليًا قبل التشغيل",
}


def missing_prerequisites(root, nodes=NODES):
    """Everything that has to exist before a scenario can start."""
    missing = []
    binary = binary_path(root)
    if not binary.is_file():
        missing.append(("./build/recap_node", OWNERS["binary"]))
    elif not os.access(str(binary), os.X_OK):
        missing.append(("./build/recap_node", "الملف موجود بس مش executable — شغّل chmod +x أو أعد البناء"))
    for node in nodes:
        path = config_path(root, node)
        if not path.is_file():
            missing.append((rel(root, path), OWNERS["config"]))
    return missing


def describe_missing(missing):
    """One readable line: the missing paths, grouped by who owns them."""
    groups = []
    for name, why in missing:
        for group in groups:
            if group[0] == why:
                group[1].append(name)
                break
        else:
            groups.append((why, [name]))
    return "؛ ".join("%s (%s)" % (", ".join(names), why) for why, names in groups)


def require_prerequisites(root, nodes=NODES):
    missing = missing_prerequisites(root, nodes)
    if missing:
        raise PrereqError(describe_missing(missing))


# ---------------------------------------------------------------------------
# Reading the unified log (section 11)
# ---------------------------------------------------------------------------

def read_log_file(path):
    """(rows, bad, blank) for one node's log. Never raises on a missing file."""
    rows, bad, blank = [], 0, 0
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            for index, raw in enumerate(handle):
                line = raw.strip()
                if not line:
                    blank += 1
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    bad += 1
                    continue
                if not isinstance(obj, dict):
                    bad += 1
                    continue
                obj["_raw"] = line
                obj["_file"] = str(path)
                obj["_seq"] = index
                rows.append(obj)
    except FileNotFoundError:
        pass
    return rows, bad, blank


def num(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return int(value)


def ts_of(row):
    value = num(row.get("ts"))
    return value if value is not None else 0


def event_of(row):
    value = row.get("event")
    return value if isinstance(value, str) else ""


def msg_of(row):
    value = row.get("msg")
    return value if isinstance(value, str) else ""


def node_of(row):
    value = row.get("node")
    return value if isinstance(value, str) else ""


def reason_of(row):
    value = row.get("reason")
    return value if isinstance(value, str) else ""


def result_of(row):
    value = row.get("result")
    return value if isinstance(value, str) else ""


def is_data_send(row):
    return event_of(row) == EV_SEND and msg_of(row) == "DATA"


def is_data_recv(row):
    return event_of(row) == EV_RECV and msg_of(row) == "DATA" and result_of(row) == "OK"


def is_boot(row):
    return event_of(row) == EV_BOOT


def sends(rows, node=None, peer=None, msg=None):
    out = []
    for row in rows:
        if event_of(row) != EV_SEND:
            continue
        if node is not None and node_of(row) != node:
            continue
        if peer is not None and row.get("peer") != peer:
            continue
        if msg is not None and msg_of(row) != msg:
            continue
        out.append(row)
    return out


def recvs(rows, node=None, peer=None, msg=None):
    out = []
    for row in rows:
        if event_of(row) != EV_RECV:
            continue
        if node is not None and node_of(row) != node:
            continue
        if peer is not None and row.get("peer") != peer:
            continue
        if msg is not None and msg_of(row) != msg:
            continue
        out.append(row)
    return out


def ids(rows):
    return {row.get("packet_id") for row in rows
            if isinstance(row.get("packet_id"), str) and row.get("packet_id") not in ("", "-")}


def packet_number(packet_id):
    """The number at the end of a packet id ("A-7" -> 7), like metrics.py reads it."""
    found = re.findall(r"\d+", str(packet_id))
    return int(found[-1]) if found else None


def in_range(values, expected):
    """Only the packet ids inside the counted range 1..expected."""
    return {value for value in values if (packet_number(value) or 0) <= expected}


def hop_pairs(rows, node=None):
    """(peer) set of the neighbours a node sent DATA to."""
    return {row.get("peer") for row in sends(rows, node=node, msg="DATA")}


def describe_ids(values, limit=6):
    values = sorted(values)
    if not values:
        return "-"
    shown = ", ".join(str(v) for v in values[:limit])
    if len(values) > limit:
        shown += " … (+%d)" % (len(values) - limit)
    return shown


# ---------------------------------------------------------------------------
# Injecting one frame by hand (sections 5 and 6), for s4 and s5
# ---------------------------------------------------------------------------

def hmac_key(root):
    """The 32-byte key from secrets/hmac.key, raw bytes or hex text."""
    path = root / "secrets" / "hmac.key"
    try:
        data = path.read_bytes()
    except FileNotFoundError:
        raise PrereqError("secrets/hmac.key مش موجود — " + OWNERS["hmac"])
    stripped = data.strip()
    if len(data) == 32:
        return data
    if len(stripped) == 64:
        try:
            return bytes.fromhex(stripped.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            pass
    if len(data) > 32:
        return data[:32]
    raise PrereqError("secrets/hmac.key لازم يكون 32 بايت (أو 64 حرف hex)، الموجود %d بايت" % len(data))


def build_frame(type_name, src, dst, tx, fields, key):
    """Canonical frame: JSON (type, src, dst, tx, then the message fields), 0x1F, HMAC hex."""
    ordered = {"type": type_name, "src": src, "dst": dst, "tx": tx}
    for name, value in fields.items():
        ordered[name] = value
    prefix = json.dumps(ordered, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    signed = prefix + (b"\x1f" if MAC_COVERS_SEPARATOR else b"")
    mac = hmaclib.new(key, signed, sha256).hexdigest().encode("ascii")
    frame = prefix + b"\x1f" + mac
    if len(frame) > CONSTANTS["MAX_DATAGRAM_BYTES"]:
        raise ValueError("frame is %d B, over MAX_DATAGRAM_BYTES" % len(frame))
    return frame


def send_frame(port, frame, bind_port=None, timeout_s=1.0):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout_s)
        if bind_port:
            sock.bind(("127.0.0.1", bind_port))
        sock.sendto(frame, ("127.0.0.1", port))
    finally:
        sock.close()
    return len(frame)


# ---------------------------------------------------------------------------
# The scenario runner
# ---------------------------------------------------------------------------

class Scenario(object):
    """One scenario: prerequisites, node processes, checks, results files."""

    def __init__(self, sid, slug, title, packets=PACKET_RANGE):
        self.sid = sid
        self.slug = slug
        self.title = title
        # Which packet ids the numbers are counted over: "1-50" keeps s1
        # deterministic while A is still sending, None counts the whole run.
        self.packet_range = packets
        self.root = repo_root()
        self.configs = {}
        self.log_paths = {}
        self.state_paths = {}
        self.procs = {}
        self.killed = set()          # nodes the scenario killed on purpose
        self.out_handles = {}
        self.checks = []
        self.notes = []
        self.started_at = None
        self.duration_s = None
        self.prereq_missing = []
        self.reset_state = []
        self.extra = {}

    # -- setup ------------------------------------------------------------

    def prepare(self):
        """Read the configs and refuse to run when the code is not there yet."""
        self.prereq_missing = missing_prerequisites(self.root)
        if self.prereq_missing:
            raise PrereqError(describe_missing(self.prereq_missing))
        for node in NODES:
            config = load_config(self.root, node)
            self.configs[node] = config
            self.log_paths[node] = log_path_of(self.root, node, config)
            self.state_paths[node] = state_paths_of(self.root, node, config)

    def state_collisions(self):
        """State files two nodes share: with one shared file the epochs clash."""
        seen, clashes = {}, []
        for node in NODES:
            for key, path in self.state_paths.get(node, {}).items():
                other = seen.setdefault(str(path), (node, key))
                if other[0] != node:
                    clashes.append((key, str(path), other[0], node))
        return clashes

    def _reset_logs_and_state(self):
        for node in NODES:
            path = self.log_paths[node]
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("", encoding="utf-8")
            out = self.root / "logs" / ("%s.out" % node)
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_text("", encoding="utf-8")
        done = set()
        for node in NODES:
            for key, path in self.state_paths.get(node, {}).items():
                if str(path) in done:
                    continue
                done.add(str(path))
                try:
                    path.unlink()
                    self.reset_state.append(rel(self.root, path))
                except FileNotFoundError:
                    pass
        (self.root / "results").mkdir(parents=True, exist_ok=True)

    @contextlib.contextmanager
    def session(self):
        """Start the five nodes, hand them to the scenario, always stop them."""
        self.prepare()
        clashes = self.state_collisions()
        for key, path, first, second in clashes:
            self.note("%s مشترك بين %s و %s (%s): العقدتين هيكتبوا على نفس الملف — "
                      "كل عقدة محتاجة ملف state بتاعها (قرار مطلوب في DECISIONS)" % (key, first, second, path))
        self._reset_logs_and_state()
        self.started_at = time.time()
        try:
            self.start_all()
            yield self
        finally:
            self.stop_all()
            self.duration_s = round(time.time() - self.started_at, 2)

    # -- processes --------------------------------------------------------

    def start(self, node):
        if node in self.procs and self.procs[node].poll() is None:
            return self.procs[node]
        binary = binary_path(self.root)
        config = self.configs[node]
        handle = open(self.root / "logs" / ("%s.out" % node), "ab", buffering=0)
        self.out_handles[node] = handle
        proc = subprocess.Popen(
            [str(binary), rel(self.root, config_path(self.root, node))],
            cwd=str(self.root),
            stdout=handle,
            stderr=subprocess.STDOUT,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
        self.procs[node] = proc
        return proc

    def start_all(self, nodes=NODES):
        for node in nodes:
            self.start(node)

    def out_tail(self, node, lines=8):
        path = self.root / "logs" / ("%s.out" % node)
        try:
            text = path.read_text(encoding="utf-8", errors="replace").strip().splitlines()
        except FileNotFoundError:
            return ""
        return "\n".join(text[-lines:])

    def _alive(self, node):
        proc = self.procs.get(node)
        return proc is not None and proc.poll() is None

    def wait_ready(self, node, timeout_s=READY_TIMEOUT_S):
        self.killed.discard(node)
        """Ready = the node logged BOOT and has spoken HELLO at least once."""

        def ready(rows):
            booted = any(is_boot(row) and node_of(row) == node for row in rows)
            hello = bool(sends(rows, node=node, msg="HELLO")) or bool(recvs(rows, node=node, msg="HELLO"))
            return booted and hello

        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if ready(self.rows()):
                return True
            if not self._alive(node):
                raise WaitTimeout(
                    "العقدة %s خرجت قبل ما تجهز (exit %s). آخر سطور logs/%s.out:\n%s"
                    % (node, self.procs[node].returncode, node, self.out_tail(node)))
            time.sleep(POLL_S)
        raise WaitTimeout("العقدة %s مش جاهزة بعد %.0f ثانية: مفيش BOOT + HELLO في %s"
                          % (node, timeout_s, rel(self.root, self.log_paths[node])))

    def wait_ready_all(self, nodes=NODES):
        for node in nodes:
            self.wait_ready(node)

    def kill9(self, node):
        proc = self.procs.get(node)
        if proc is None or proc.poll() is not None:
            raise WaitTimeout("العقدة %s مش شغالة، مينفعش kill -9" % node)
        os.kill(proc.pid, signal.SIGKILL)
        proc.wait(timeout=STOP_GRACE_S)
        self.killed.add(node)
        return proc.pid

    def restart(self, node, delay_s=RESTART_DELAY_S):
        if delay_s:
            time.sleep(delay_s)
        self.killed.discard(node)
        proc = self.start(node)
        self.wait_ready(node)
        return proc

    def stop(self, node):
        proc = self.procs.get(node)
        if proc is not None and proc.poll() is None:
            try:
                proc.terminate()
                proc.wait(timeout=STOP_GRACE_S)
            except subprocess.TimeoutExpired:
                os.kill(proc.pid, signal.SIGKILL)
                proc.wait(timeout=STOP_GRACE_S)
        handle = self.out_handles.pop(node, None)
        if handle is not None:
            try:
                handle.close()
            except OSError:
                pass

    def stop_all(self):
        for node in NODES:
            self.stop(node)

    # -- log reading ------------------------------------------------------

    def rows(self):
        rows, _, _ = self.rows_with_counts()
        return rows

    def rows_with_counts(self):
        rows, bad, blank = [], 0, 0
        for node in NODES:
            path = self.log_paths.get(node) or (self.root / "logs" / ("%s.log" % node))
            node_rows, node_bad, node_blank = read_log_file(path)
            rows.extend(node_rows)
            bad += node_bad
            blank += node_blank
        rows.sort(key=lambda row: (ts_of(row), node_of(row), row.get("_seq", 0)))
        return rows, bad, blank

    def wait_until(self, predicate, timeout_s, what):
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            rows = self.rows()
            value = predicate(rows)
            if value:
                return value
            for node in NODES:
                if node in self.killed:
                    continue
                if node in self.procs and not self._alive(node):
                    raise WaitTimeout(
                        "العقدة %s وقعت وأنا مستني %s (exit %s). آخر سطور logs/%s.out:\n%s"
                        % (node, what, self.procs[node].returncode, node, self.out_tail(node)))
            time.sleep(POLL_S)
        raise WaitTimeout("مستنيت %s %.0f ثانية ومحصلش" % (what, timeout_s))

    # -- traffic ----------------------------------------------------------

    def expected_packets(self):
        """How many DATA packets A is expected to send.

        Contract section 12 says "send DATA from A to E" and stops there: the
        way a node is told to originate traffic is not in the contract. If
        config/node_A.json carries an optional "test_traffic" object
        ({"count": 50, "interval_ms": 20, "dest": "E"}), its count is used, so
        the harness follows whatever convention the team settles on; otherwise
        the scenario waits for EXPECTED_PACKETS and says so if fewer arrive.
        """
        traffic = self.configs.get(SOURCE, {}).get("test_traffic")
        if isinstance(traffic, dict):
            count = num(traffic.get("count"))
            if count and count > 0:
                return count
        return EXPECTED_PACKETS

    def wait_data_started(self, timeout_s=DATA_TIMEOUT_S):
        """A is sending DATA and at least one packet reached E."""
        def started(rows):
            sent = sends(rows, node=SOURCE, msg="DATA")
            delivered = [row for row in rows if is_data_recv(row) and node_of(row) == DEST]
            return (sent, delivered) if sent and delivered else None

        return self.wait_until(started, timeout_s,
                               "DATA من %s توصل %s (لو A مش بيبعت خالص، راجع مين بيبدأ "
                               "الـ traffic: src/main.cpp)" % (SOURCE, DEST))

    def wait_delivered(self, count, timeout_s=DATA_TIMEOUT_S):
        def enough(rows):
            delivered = [row for row in rows if is_data_recv(row) and node_of(row) == DEST]
            return delivered if len(delivered) >= count else None

        return self.wait_until(enough, timeout_s,
                               "%d حزمة DATA توصل %s" % (count, DEST))

    def wait_rejoin(self, node, after_ts, timeout_s=RECOVERY_TIMEOUT_S):
        """Reconciliation finished for a returning node: REJOIN_READY seen."""
        def done(rows):
            for row in rows:
                if ts_of(row) < (after_ts or 0):
                    continue
                if msg_of(row) == "REJOIN_READY":
                    return row
            return None

        return self.wait_until(done, timeout_s,
                               "REJOIN_READY لـ %s بعد إعادة التشغيل (القسم 9)" % node)

    # -- checks and notes -------------------------------------------------

    def check(self, ok, name, detail=""):
        self.checks.append({"name": name, "ok": bool(ok), "detail": detail})
        return bool(ok)

    def note(self, text):
        self.notes.append(text)

    def failed(self):
        return [check for check in self.checks if not check["ok"]]

    # -- metrics and results ----------------------------------------------

    def merge_logs(self):
        rows, _, _ = self.rows_with_counts()
        path = self.root / "results" / ("%s.log" % self.slug)
        with open(path, "w", encoding="utf-8") as handle:
            for row in rows:
                handle.write(row.get("_raw", "") + "\n")
        return path

    def run_metrics(self, log_file):
        out = self.root / "results" / ("%s_metrics.json" % self.sid)
        cmd = [
            sys.executable, str(self.root / "scripts" / "metrics.py"),
            rel(self.root, log_file),
            "--src", SOURCE, "--dest", DEST,
            "--out", str(out),
            "--quiet",
        ]
        if self.packet_range:
            cmd.extend(["--packets", self.packet_range])
        proc = subprocess.run(cmd, cwd=str(self.root), capture_output=True, text=True)
        if proc.returncode != 0:
            self.note("metrics.py خرج بـ %d: %s" % (proc.returncode, (proc.stderr or proc.stdout).strip()))
            return None, out
        try:
            with open(out, "r", encoding="utf-8") as handle:
                document = json.load(handle)
        except (OSError, json.JSONDecodeError) as exc:
            self.note("مقدرتش أقرأ مخرجات metrics.py: %s" % exc)
            return None, out
        scenarios = document.get("scenarios") or []
        return (scenarios[0] if scenarios else None), out

    def finish(self):
        """Merge the logs, run metrics, write results/sN.json and results/sN.txt."""
        log_file = self.merge_logs()
        metrics, metrics_file = self.run_metrics(log_file)
        rows, bad, blank = self.rows_with_counts()

        if bad:
            self.note("%d سطر في اللوج مش JSON صالح" % bad)

        missing_keys = {}
        for row in rows:
            for key in LOG_KEYS:
                if key not in row:
                    missing_keys[key] = missing_keys.get(key, 0) + 1
        for key in sorted(missing_keys):
            self.note("المفتاح %s ناقص في %d سطر (القسم 11)" % (key, missing_keys[key]))

        verdict = "PASS" if not self.failed() and self.checks else "FAIL"
        packets = (metrics or {}).get("packets", {})
        overhead = (metrics or {}).get("overhead", {})
        recovery = (metrics or {}).get("recovery_ms")

        document = {
            "scenario": self.sid,
            "slug": self.slug,
            "title": self.title,
            "verdict": verdict,
            "checks": self.checks,
            "notes": self.notes,
            "metrics": metrics,
            "metrics_file": rel(self.root, metrics_file),
            "merged_log": rel(self.root, log_file),
            "log_lines": len(rows),
            "bad_lines": bad,
            "packet_range": self.packet_range,
            "nodes": {node: PORTS[node] for node in NODES},
            "state_files_reset": self.reset_state,
            "state_collisions": ["%s: %s shared by %s and %s" % item for item in self.state_collisions()],
            "duration_s": self.duration_s,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        document.update(self.extra)

        json_path = self.root / "results" / ("%s.json" % self.sid)
        with open(json_path, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2, ensure_ascii=False)
            handle.write("\n")

        txt_path = self.root / "results" / ("%s.txt" % self.sid)
        with open(txt_path, "w", encoding="utf-8") as handle:
            handle.write(self.report_text(metrics, verdict))
        self.paths = {"json": rel(self.root, json_path), "txt": rel(self.root, txt_path),
                      "log": rel(self.root, log_file), "metrics": rel(self.root, metrics_file)}

        line = self.verdict_line(verdict, packets, overhead, recovery)
        print(line)
        return EXIT_PASS if verdict == "PASS" else EXIT_FAIL

    def write_prereq_results(self, error):
        """results/sN.json for the state the team will actually run this in."""
        out_dir = self.root / "results"
        out_dir.mkdir(parents=True, exist_ok=True)
        document = {
            "scenario": self.sid,
            "slug": self.slug,
            "title": self.title,
            "verdict": "MISSING_PREREQUISITES",
            "missing": [{"path": name, "owner": why} for name, why in self.prereq_missing],
            "message": str(error),
            "checks": [],
            "notes": ["مفيش حاجة اتشغلت: السيناريو مش هيعدي قبل ما الملفات دي تبقى موجودة"],
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        }
        path = out_dir / ("%s.json" % self.sid)
        with open(path, "w", encoding="utf-8") as handle:
            json.dump(document, handle, indent=2, ensure_ascii=False)
            handle.write("\n")
        return path

    def verdict_line(self, verdict, packets, overhead, recovery):
        bits = []
        if packets:
            bits.append("sent %s / delivered %s / lost %s"
                        % (packets.get("sent"), packets.get("delivered"), packets.get("lost")))
        if recovery is not None:
            bits.append("recovery %d ms" % recovery)
        bpp = overhead.get("bytes_per_delivered_packet") if overhead else None
        bits.append("overhead %s B/packet" % (bpp if bpp is not None else "n/a"))
        numbers = ", ".join(bits)
        if verdict == "PASS":
            return "PASS %s: %s — %s" % (self.slug, numbers, self.paths["json"])
        failed = self.failed()
        if failed:
            first = failed[0]
            detail = (": " + first["detail"]) if first["detail"] else ""
            return "FAIL %s: %s%s — %d من %d فحص فشل، التفاصيل في %s" % (
                self.slug, first["name"], detail, len(failed), len(self.checks), self.paths["txt"])
        return "FAIL %s: مفيش فحوصات اتسجلت — %s" % (self.slug, self.paths["txt"])

    def report_text(self, metrics, verdict):
        lines = []
        lines.append("RECAP-AODV — %s: %s" % (self.sid, self.title))
        lines.append("النتيجة: %s" % verdict)
        lines.append("")
        lines.append("الأرقام (القسم 12):")
        if metrics:
            recovery = metrics.get("recovery_ms")
            packets = metrics.get("packets", {})
            overhead = metrics.get("overhead", {})
            lines.append("  زمن الاستعادة: %s" % ("%d ms" % recovery if recovery is not None else "مش منطبق/مش محسوب"))
            lines.append("  DATA مرسلة: %s" % packets.get("sent"))
            lines.append("  DATA مسلَّمة: %s" % packets.get("delivered"))
            lines.append("  DATA مفقودة: %s" % packets.get("lost"))
            if packets.get("lost_ids"):
                lines.append("  أرقام المفقود: %s" % describe_ids(packets.get("lost_ids")))
            bpp = overhead.get("bytes_per_delivered_packet")
            lines.append("  overhead: %s" % ("%s بايت/حزمة" % bpp if bpp is not None else "مش محسوب"))
            if overhead.get("msg_send_lines_without_bytes"):
                lines.append("  تحذير: %d سطر MSG_SEND من غير extra.bytes"
                             % overhead["msg_send_lines_without_bytes"])
        else:
            lines.append("  metrics.py مجابتش تقرير — شوف الملاحظات")
        lines.append("")
        lines.append("الفحوصات:")
        for check in self.checks:
            lines.append("  [%s] %s%s" % ("OK" if check["ok"] else "FAIL", check["name"],
                                          (": " + check["detail"]) if check["detail"] else ""))
        if self.notes:
            lines.append("")
            lines.append("ملاحظات:")
            for note in self.notes:
                lines.append("  - %s" % note)
        lines.append("")
        lines.append("اللوج المجمّع: %s" % rel(self.root, self.root / "results" / ("%s.log" % self.slug)))
        lines.append("")
        return "\n".join(lines)


def main(scenario, argv=None):
    """Run one scenario file: prerequisites, session, verdict, exit code."""
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--help" in argv or "-h" in argv:
        print("%s — %s" % (scenario.sid, scenario.title))
        print("شغّله من جذر الريبو: python3 %s" % sys.argv[0])
        print("بياخد المنافذ والجيران من القسم 4، والثوابت من القسم 7، واللوج من القسم 11.")
        print("بيكتب results/%s.json و results/%s.txt و results/%s.log" % (scenario.sid, scenario.sid, scenario.slug))
        return EXIT_PASS
    try:
        with scenario.session():
            scenario.body()
    except PrereqError as exc:
        print("MISSING %s: %s" % (scenario.slug, exc))
        print("السيناريو مستني الكود: مش هيعدي قبل ما الملفات دي تبقى موجودة. "
              "مفيش حاجة اتشغلت ومفيش لوج اتكتب.")
        try:
            print("سجلت الحالة في %s" % rel(scenario.root, scenario.write_prereq_results(exc)))
        except OSError:
            pass
        return EXIT_PREREQ
    except WaitTimeout as exc:
        scenario.check(False, "السيناريو كمل لآخره", str(exc))
        return scenario.finish()
    return scenario.finish()
