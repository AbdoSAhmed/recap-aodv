#!/usr/bin/env python3
"""s4 — replay من جيل قديم: حزمة قديمة بعد اعتماد epoch جديدة (القسم 12، بند 4).

Steps: run traffic, restart B so a new epoch is adopted, then put an old DATA
packet back on the wire with a valid frame HMAC but the old epoch.
Expected: MSG_DROP with reason=EPOCH_MISMATCH, no effect on the route.

The replay is the one step the contract does not hand to a node: the harness
builds the frame itself (section 5 format, section 6 fields, key from
secrets/hmac.key) and sends it to E as if it came from B.

Run:  python3 tests/scenarios/s4_replay_old_generation.py
Out:  results/s4.json, results/s4.txt, results/s4_replay_old_epoch.log
"""

import sys
import time

import harness as H


class ReplayOldGeneration(H.Scenario):
    def __init__(self):
        H.Scenario.__init__(self, "s4", "s4_replay_old_epoch",
                            "replay حزمة من جيل قديم بعد اعتماد epoch جديدة",
                            packets=None)

    def body(self):
        self.wait_ready_all()
        self.wait_data_started()

        rows = self.rows()
        delivered = [row for row in rows if H.is_data_recv(row) and H.node_of(row) == H.DEST]
        old = delivered[-1]
        old_packet = old.get("packet_id")
        old_seq = H.num(old.get("link_sequence")) or 0
        old_epoch = H.num(old.get("sender_epoch")) or 0
        self.note("الحزمة اللي هتتعاد: packet_id=%s، link_sequence=%d، epoch=%d"
                  % (old_packet, old_seq, old_epoch))

        # Advance the epoch: B restarts, the neighbour adopts epoch+1 (section 9).
        kill_ts = int(time.time() * 1000)
        self.kill9("B")
        self.restart("B")
        rejoin = self.wait_rejoin("B", kill_ts)

        rows = self.rows()
        epochs = [H.num(row.get("sender_epoch")) or 0 for row in rows
                  if H.ts_of(row) >= kill_ts and H.node_of(row) == "B"]
        new_epoch = max(epochs) if epochs else 0
        self.note("epoch بعد الإعادة: %d (كان %d)" % (new_epoch, old_epoch))

        key = H.hmac_key(self.root)
        tx = 900000 + int(time.time()) % 100000
        frame = H.build_frame(
            "DATA", "B", "E", tx,
            {
                "packet_id": old_packet,
                "ttl": H.CONSTANTS["RREQ_TTL"],
                "link_sequence": old_seq,
                "app_payload": "replay-of-generation-%d" % old_epoch,
                H.FRAME_EPOCH_FIELD: old_epoch,
            },
            key,
        )
        inject_ts = int(time.time() * 1000)
        size = H.send_frame(H.PORTS[H.DEST], frame)
        self.note("اتبعتت حزمة replay (%d بايت) لـ %s عند %d" % (size, H.DEST, inject_ts))

        def dropped(rows_):
            for row in rows_:
                if H.ts_of(row) < inject_ts:
                    continue
                if H.event_of(row) == H.EV_DROP and H.node_of(row) == H.DEST:
                    return row
            return None

        try:
            drop = self.wait_until(dropped, H.RECOVERY_TIMEOUT_S, "MSG_DROP عند %s للحزمة القديمة" % H.DEST)
        except H.WaitTimeout as exc:
            self.check(False, "الحزمة القديمة اترفضت بـ MSG_DROP", str(exc))
            drop = None

        if drop is not None:
            reason = H.reason_of(drop)
            self.check(H.result_of(drop) == "FAIL", "MSG_DROP بـ result=FAIL",
                       "اللي اتكتب: %s" % H.result_of(drop))
            self.check(reason == "EPOCH_MISMATCH", "سبب الرفض EPOCH_MISMATCH",
                       "السبب اللي اتكتب: %s" % (reason or "-"))
            if reason == "HMAC_FAIL":
                self.note("HMAC_FAIL معناها إن الـ frame اللي الـ harness بيبنيه مش مطابق للعقدة: "
                          "راجع ترتيب المفاتيح وحقل الـ epoch وتغطية الـ 0x1F في القسم 5")

            rows = self.rows()
            after = [row for row in rows if H.ts_of(row) >= H.ts_of(drop)]
            rerr = [row for row in after if H.msg_of(row) == "RERR"]
            self.check(not rerr, "مفيش RERR بعد الرفض (المسار متأثرش)",
                       "%d سطر RERR" % len(rerr))

            def still_flowing(rows_):
                for row in rows_:
                    if H.ts_of(row) <= H.ts_of(drop):
                        continue
                    if H.is_data_recv(row) and H.node_of(row) == H.DEST:
                        return row
                return None

            try:
                later = self.wait_until(still_flowing, H.RECOVERY_TIMEOUT_S,
                                        "DATA عادية لسه بتوصل بعد الحزمة المرفوضة")
                self.check(True, "DATA عادية لسه بتوصل بعد الرفض",
                           "packet_id=%s عند %d" % (later.get("packet_id"), H.ts_of(later)))
            except H.WaitTimeout as exc:
                self.check(False, "DATA عادية لسه بتوصل بعد الرفض", str(exc))

        self.extra["replayed_packet"] = old_packet
        self.extra["replayed_epoch"] = old_epoch
        self.extra["current_epoch_after_restart"] = new_epoch
        self.extra["inject_ts"] = inject_ts
        self.extra["rejoin_ts"] = H.ts_of(rejoin)


def main():
    return H.main(ReplayOldGeneration())


if __name__ == "__main__":
    sys.exit(main())
