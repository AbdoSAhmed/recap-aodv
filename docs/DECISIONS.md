# DECISIONS

أي عضو يلاقي تعارض أو غموض يكتبه هنا، وروضه ترد في نفس اليوم.

## 2026-12-12 — تثبيت أسماء الأحداث في اللوج (روضه)

اللوج الموحد (القسم 11) بيتقرأ بالاسم، فالأسماء اللي تحت هي الوحيدة اللي أي موديول يكتبها، وأي إضافة أو تغيير يعدّي على روضه الأول.

- أحداث ثابتة في العقد: `MSG_SEND`، `MSG_DROP`، `RETRY_PENDING`.
- أحداث زوّدتها في الـ Logger: `BOOT` (أول سطر بعد `init`، ومنه يتحسب زمن الاستعادة في `recap_test metrics`)، و`MSG_RECV` (كل رسالة واردة مقبولة).
- كل رسالة يتكتب نوعها في `msg`: `HELLO`، `RREQ`، `RREP`، `RERR`، `RERR_ACK`، `DATA`، `REJOIN_ANNOUNCE`، `CHALLENGE`، `EPOCH_PROOF`، `REJOIN_ACK`، `REJOIN_CONFIRM`، `REJOIN_READY`، `EPOCH_NACK`. يعني المصالحة تتسجل `MSG_SEND`/`MSG_RECV` بـ `msg=REJOIN_READY`، مش حدث اسمه `REJOIN_READY`.
- `MSG_DROP` لازم معاه `reason` من العقد: `HMAC_FAIL` أو `EPOCH_MISMATCH`، و`EPOCH_NACK` معاه `STALE_EPOCH` أو `REPLAY`.
- كل `MSG_SEND` يكتب حجم الـ datagram في `extra.bytes`، وهو المدخل الوحيد لحساب الـ overhead.
