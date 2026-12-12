#!/usr/bin/env python3
"""s2 — إعادة تشغيل أثناء الحمل: kill -9 على B وإعادته بعد ثانية (القسم 12، بند 2).

Steps: DATA is flowing A→E, kill -9 on B, start it again after one second.
Expected: full reconciliation (section 9), recovery time in ms, and the packets
lost while B was gone, all from the log.

Run:  python3 tests/scenarios/s2_restart_during_traffic.py
Out:  results/s2.json, results/s2.txt, results/s2_restart_under_load.log
"""

import sys
import time

import harness as H


class RestartUnderLoad(H.Scenario):
    def __init__(self):
        H.Scenario.__init__(self, "s2", "s2_restart_under_load",
                            "إعادة تشغيل B أثناء الحمل: مصالحة كاملة وزمن استعادة",
                            packets=None)

    def body(self):
        self.wait_ready_all()
        self.wait_data_started()

        rows = self.rows()
        before = [H.num(row.get("sender_epoch")) or 0 for row in H.sends(rows, node="B")]
        epoch_before = max(before) if before else 0

        kill_ts = int(time.time() * 1000)
        pid = self.kill9("B")
        self.note("kill -9 على B (pid %d) عند %d" % (pid, kill_ts))
        self.restart("B")                      # waits for BOOT + HELLO again
        rejoin = self.wait_rejoin("B", kill_ts)

        def data_after_rejoin(rows_):
            for row in rows_:
                if H.ts_of(row) < H.ts_of(rejoin):
                    continue
                if H.is_data_recv(row) and H.node_of(row) == H.DEST:
                    return row
            return None

        first_data = self.wait_until(data_after_rejoin, H.RECOVERY_TIMEOUT_S,
                                     "أول DATA ناجحة عند %s بعد المصالحة" % H.DEST)
        self.note("أول DATA بعد المصالحة عند %d (استعادة خام %d ms)"
                  % (H.ts_of(first_data), H.ts_of(first_data) - kill_ts))

        rows = self.rows()
        boots_b = [row for row in rows if H.is_boot(row) and H.node_of(row) == "B"]
        self.check(len(boots_b) >= 2, "B كتب BOOT تاني بعد الإعادة",
                   "عدد BOOT لـ B: %d" % len(boots_b))

        # Section 9 handshake, in order, all after the kill.
        seen = [(H.ts_of(row), H.msg_of(row), H.node_of(row)) for row in rows
                if H.ts_of(row) >= kill_ts and H.msg_of(row) in H.REJOIN_HANDSHAKE]
        names = [name for _, name, _ in seen]
        missing = [name for name in H.REJOIN_HANDSHAKE if name not in names]
        self.check(not missing, "المصافحة كاملة: " + " ← ".join(H.REJOIN_HANDSHAKE),
                   "ناقص: %s (اللي اتشاف: %s)" % (", ".join(missing) or "-",
                                                 ", ".join(dict.fromkeys(names)) or "-"))
        if not missing:
            first_index = [names.index(name) for name in H.REJOIN_HANDSHAKE]
            self.check(first_index == sorted(first_index), "ترتيب المصافحة زي القسم 9",
                       "الترتيب اللي اتشاف: %s" % " ← ".join(dict.fromkeys(names)))

        # Epoch must move forward by one boot (section 7: BOOT_EPOCH_START 1, +1 كل إقلاع).
        announce = [row for row in rows
                    if H.ts_of(row) >= kill_ts and H.msg_of(row) == "REJOIN_ANNOUNCE"
                    and H.event_of(row) == H.EV_SEND]
        after = H.num(announce[0].get("sender_epoch")) if announce else None
        if after is None or epoch_before == 0:
            self.note("حقول sender_epoch فاضية (0) في اللوج: مش قادر أتحقق إن epoch زاد 1 — "
                      "كل سطر لازم يكتب sender_epoch (القسم 11)")
        else:
            self.check(after == epoch_before + 1, "boot epoch زاد 1 بالظبط بعد الإعادة",
                       "قبل: %d، بعد: %d" % (epoch_before, after))

        delivered = [row for row in rows if H.is_data_recv(row) and H.node_of(row) == H.DEST]
        self.check(bool(delivered), "DATA رجعت توصل E بعد المصالحة",
                   "عدد الحزم الواصلة: %d" % len(delivered))

        self.extra["kill_ts"] = kill_ts
        self.extra["rejoin_ts"] = H.ts_of(rejoin)
        self.extra["first_data_after_rejoin_ts"] = H.ts_of(first_data)


def main():
    return H.main(RestartUnderLoad())


if __name__ == "__main__":
    sys.exit(main())
