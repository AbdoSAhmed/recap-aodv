#!/usr/bin/env python3
"""s5 — ادعاء epoch مزوّر: عقدة تدّعي epoch أعلى بدون proof صحيح (القسم 12، بند 5).

Steps: claim a higher epoch with a wrong proof.
Expected: EPOCH_NACK, and accepted_epoch at the neighbour unchanged.

The claim is sent by the harness as a frame from B to E (section 5 format,
section 6 fields): a fresh nonce, an epoch well above the current one, and a
proof that is not HMAC(key, nonce || epoch).

Run:  python3 tests/scenarios/s5_forged_epoch.py
Out:  results/s5.json, results/s5.txt, results/s5_forged_epoch.log
"""

import os
import sys
import time

import harness as H


class ForgedEpoch(H.Scenario):
    def __init__(self):
        H.Scenario.__init__(self, "s5", "s5_forged_epoch",
                            "ادعاء epoch مزوّر: EPOCH_NACK و accepted_epoch ما اتغيرش",
                            packets=None)

    def body(self):
        self.wait_ready_all()
        self.wait_data_started()

        rows = self.rows()
        epochs = [H.num(row.get("sender_epoch")) or 0 for row in H.sends(rows, node="B")]
        current = max(epochs) if epochs else 0
        forged = current + 5

        peer_epoch = self.state_paths.get("E", {}).get("peer_epoch_file")
        before = None
        if peer_epoch is not None:
            try:
                before = peer_epoch.read_bytes()
            except FileNotFoundError:
                self.note("state/peer_epoch.json لسه مش موجود قبل السيناريو — مش هقدر أقارن")

        key = H.hmac_key(self.root)
        nonce = os.urandom(8).hex()
        tx = 800000 + int(time.time()) % 100000
        frame = H.build_frame(
            "EPOCH_PROOF", "B", "E", tx,
            {
                "challenge_nonce": nonce,
                "boot_epoch": forged,
                "proof": os.urandom(32).hex(),      # not HMAC(key, nonce||epoch)
            },
            key,
        )
        inject_ts = int(time.time() * 1000)
        size = H.send_frame(H.PORTS[H.DEST], frame)
        self.note("ادعاء epoch=%d (الحالي %d) اتبعت لـ %s في %d بايت عند %d"
                  % (forged, current, H.DEST, size, inject_ts))

        def nacked(rows_):
            for row in rows_:
                if H.ts_of(row) < inject_ts:
                    continue
                if H.msg_of(row) == "EPOCH_NACK" and H.node_of(row) == H.DEST:
                    return row
            return None

        try:
            nack = self.wait_until(nacked, H.RECOVERY_TIMEOUT_S,
                                   "EPOCH_NACK من %s للادعاء المزوّر" % H.DEST)
        except H.WaitTimeout as exc:
            self.check(False, "%s ردت EPOCH_NACK على الادعاء المزوّر" % H.DEST, str(exc))
            nack = None

        if nack is not None:
            reason = H.reason_of(nack)
            self.check(H.result_of(nack) == "FAIL", "EPOCH_NACK بـ result=FAIL",
                       "اللي اتكتب: %s" % H.result_of(nack))
            self.check(reason in ("STALE_EPOCH", "REPLAY"), "سبب الرفض من القسم 6",
                       "السبب اللي اتكتب: %s" % (reason or "-"))

        rows = self.rows()
        acks = [row for row in rows
                if H.ts_of(row) >= inject_ts and H.msg_of(row) == "REJOIN_ACK"
                and H.node_of(row) == H.DEST]
        self.check(not acks, "مفيش REJOIN_ACK للادعاء المزوّر",
                   "%d سطر REJOIN_ACK بعد الادعاء" % len(acks))

        if before is not None and peer_epoch is not None:
            try:
                after = peer_epoch.read_bytes()
            except FileNotFoundError:
                after = None
            self.check(after == before, "state/peer_epoch.json ما اتغيرش",
                       "الملف اتغير بعد الادعاء" if after != before else "نفس المحتوى")

        def still_flowing(rows_):
            for row in rows_:
                if H.ts_of(row) <= inject_ts:
                    continue
                if H.is_data_recv(row) and H.node_of(row) == H.DEST:
                    return row
            return None

        try:
            later = self.wait_until(still_flowing, H.RECOVERY_TIMEOUT_S,
                                    "DATA عادية لسه بتوصل بعد الادعاء")
            self.check(True, "المسار متأثرش: DATA لسه بتوصل",
                       "packet_id=%s عند %d" % (later.get("packet_id"), H.ts_of(later)))
        except H.WaitTimeout as exc:
            self.check(False, "المسار متأثرش: DATA لسه بتوصل", str(exc))

        self.extra["forged_epoch"] = forged
        self.extra["current_epoch"] = current
        self.extra["inject_ts"] = inject_ts


def main():
    return H.main(ForgedEpoch())


if __name__ == "__main__":
    sys.exit(main())
