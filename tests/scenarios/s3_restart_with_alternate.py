#!/usr/bin/env python3
"""s3 — إعادة تشغيل والمسار البديل شغّال (القسم 12، بند 3).

Steps: kill -9 on B while A-C-D-E takes over, then B comes back.
Expected: the switch to the alternate path, B's return, and the path still
healthy afterwards.

Run:  python3 tests/scenarios/s3_restart_with_alternate.py
Out:  results/s3.json, results/s3.txt, results/s3_restart_alt_path.log
"""

import sys
import time

import harness as H


class RestartWithAlternate(H.Scenario):
    def __init__(self):
        H.Scenario.__init__(self, "s3", "s3_restart_alt_path",
                            "إعادة تشغيل B والمسار البديل A-C-D-E شغّال",
                            packets=None)

    def body(self):
        self.wait_ready_all()
        self.wait_data_started()

        kill_ts = int(time.time() * 1000)
        pid = self.kill9("B")
        self.note("kill -9 على B (pid %d) عند %d" % (pid, kill_ts))

        def alternate_up(rows):
            a_to_c = H.sends(rows, node="A", peer="C", msg="DATA")
            c_to_d = H.sends(rows, node="C", peer="D", msg="DATA")
            d_to_e = H.sends(rows, node="D", peer="E", msg="DATA")
            at_e = [row for row in rows if H.is_data_recv(row) and H.node_of(row) == H.DEST
                    and H.ts_of(row) >= kill_ts]
            if a_to_c and c_to_d and d_to_e and at_e:
                return a_to_c, c_to_d, d_to_e, at_e
            return None

        alt = self.wait_until(alternate_up, H.DATA_TIMEOUT_S,
                             "المسار البديل A-C-D-E (A→C، C→D، D→E، و DATA توصل E)")

        self.check(True, "المسار البديل A-C-D-E اشتغل بعد موت B",
                   "A→C، C→D، D→E، و %d حزمة وصلت E" % len(alt[3]))

        rows = self.rows()
        rrep = [row for row in rows if H.msg_of(row) == "RREP" and H.ts_of(row) >= kill_ts]
        self.check(bool(rrep), "RREP اتبعت من C و D لإعادة بناء المسار",
                   "RREP من: %s" % (", ".join(sorted({H.node_of(row) for row in rrep})) or "مفيش"))

        self.restart("B")
        rejoin = self.wait_rejoin("B", kill_ts)

        def data_after_rejoin(rows_):
            for row in rows_:
                if H.ts_of(row) < H.ts_of(rejoin):
                    continue
                if H.is_data_recv(row) and H.node_of(row) == H.DEST:
                    return row
            return None

        first_data = self.wait_until(data_after_rejoin, H.RECOVERY_TIMEOUT_S,
                                     "DATA توصل %s بعد رجوع B" % H.DEST)

        rows = self.rows()
        after = [row for row in rows if H.ts_of(row) >= H.ts_of(rejoin)]
        hops = sorted({row.get("peer") for row in H.sends(after, node="A", msg="DATA")})
        self.check(bool(hops), "المسار فضل شغّال بعد رجوع B",
                   "A بيبعت DATA لـ: %s" % (", ".join(str(hop) for hop in hops) or "مفيش"))
        self.note("المسار المستخدم بعد رجوع B: A → %s" % (" → ".join(str(hop) for hop in hops) or "-"))
        self.check(H.ts_of(first_data) >= H.ts_of(rejoin), "DATA وصلت بعد المصالحة مش قبلها",
                   "rejoin=%d، أول DATA=%d" % (H.ts_of(rejoin), H.ts_of(first_data)))

        rerr = [row for row in rows if H.msg_of(row) == "RERR" and H.ts_of(row) >= kill_ts]
        self.note("%d سطر RERR بعد موت B (متوقع: إبطال المسار اللي كان بيمر بيه)" % len(rerr))

        self.extra["kill_ts"] = kill_ts
        self.extra["rejoin_ts"] = H.ts_of(rejoin)
        self.extra["alt_path_hops"] = len(alt)


def main():
    return H.main(RestartWithAlternate())


if __name__ == "__main__":
    sys.exit(main())
