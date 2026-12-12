#!/usr/bin/env python3
"""s1 — خط الأساس: DATA من A لـ E على المسار A-B-E (العقد القسم 12، بند 1).

Steps (contract section 12): start A..E, send DATA from A to E.
Expected: route A-B-E, every packet arrives, zero loss, overhead computed.

Run:  python3 tests/scenarios/s1_baseline.py
Out:  results/s1.json, results/s1.txt, results/s1_baseline.log
"""

import sys

import harness as H


class Baseline(H.Scenario):
    def __init__(self):
        H.Scenario.__init__(self, "s1", "s1_baseline",
                            "خط الأساس: DATA من A لـ E على A-B-E")

    def body(self):
        self.wait_ready_all()
        expected = self.expected_packets()
        self.note("متوقع %d حزمة DATA من %s لـ %s" % (expected, H.SOURCE, H.DEST))
        self.wait_delivered(expected)

        rows = self.rows()
        boots = {H.node_of(row) for row in rows if H.is_boot(row)}
        self.check(len(boots) == 5, "الخمس عقد قلعوا وكتبوا BOOT",
                   "اللي قلع: %s" % (", ".join(sorted(boots)) or "مفيش"))

        sent_ids = H.in_range(H.ids(H.sends(rows, node=H.SOURCE, msg="DATA")), expected)
        self.check(bool(sent_ids), "%s بعت DATA" % H.SOURCE,
                   "أرقام الحزم: %s" % H.describe_ids(sent_ids))

        # The path is proven by peer= on every hop (tests/scenarios/README.md).
        a_to_b = H.in_range(H.ids(H.sends(rows, node="A", peer="B", msg="DATA")), expected)
        b_to_e = H.in_range(H.ids(H.sends(rows, node="B", peer="E", msg="DATA")), expected)
        at_e = H.in_range(H.ids([row for row in rows
                                 if H.is_data_recv(row) and H.node_of(row) == H.DEST]), expected)

        self.check(sent_ids and a_to_b == sent_ids, "A بعت كل الحزم للجار B",
                   "ناقص عند A→B: %s" % H.describe_ids(sent_ids - a_to_b))
        self.check(sent_ids and b_to_e == sent_ids, "B مرر كل الحزم لـ E (مسار A-B-E)",
                   "ناقص عند B→E: %s" % H.describe_ids(sent_ids - b_to_e))
        self.check(sent_ids and at_e == sent_ids, "E استقبل كل الحزم بـ result=OK",
                   "ناقص عند E: %s" % H.describe_ids(sent_ids - at_e))

        drops = [row for row in rows if H.event_of(row) == H.EV_DROP]
        self.check(not drops, "صفر MSG_DROP في خط الأساس",
                   "%d سطر MSG_DROP: %s" % (len(drops),
                                            ", ".join(sorted({H.reason_of(row) or "-" for row in drops}))))

        self.extra["path"] = ["A", "B", "E"]
        self.extra["packets_expected"] = expected


def main():
    return H.main(Baseline())


if __name__ == "__main__":
    sys.exit(main())
