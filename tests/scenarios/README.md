# سيناريوهات الاختبار الخمسة (القسم 12 من العقد)

كل سيناريو بيكتب لوج كامل في `results/` (`s1_baseline.log` … `s5_forged.log`)،
وبعدها `python3 scripts/metrics.py results/` يطلع زمن الاستعادة والحزم المرسلة/المسلَّمة/المفقودة والـ overhead.

اللوج هو الحُجّة: كل رقم في التقرير لازم يطلع من سطر في اللوج. الأحداث المكتوبة هنا هي نفسها اللي `scripts/metrics.py` بيقراها،
ولو حد سمّى حدث بشكل مختلف يقول لروضه قبل ما يشغّل السيناريو. `peer` في كل سطر هو الجار اللي اتبعتله أو اتستقبل منه، فهو اللي يثبت المسار.

## 1. خط الأساس — `s1_baseline`

1. تشغيل A و B و C و D و E من `config/node_*.json`، ثم إرسال DATA من A إلى E.
2. المتوقع: المسار A-B-E، كل الحزم تصل، صفر فقد، والـ overhead محسوب.
3. الأحداث: `MSG_SEND` بـ `msg=DATA` من A بـ `peer=B`، ثم `peer=E` من B، و`MSG_RECV` بـ `msg=DATA` و`result=OK` على E بنفس `packet_id`؛ صفر `MSG_DROP`.

## 2. إعادة تشغيل تحت الحمل — `s2_restart_under_load`

1. DATA شغّالة من A لـ E، ثم `kill -9` على B، وإعادته بعد ثانية.
2. المتوقع: مصالحة كاملة (القسم 9)، وزمن استعادة بالمللي ثانية، والحزم المفقودة أثناء الغياب محسوبة.
3. الأحداث: حدث `BOOT` تاني لـ B (أو `REJOIN_ANNOUNCE` منه)، ثم `CHALLENGE` و`EPOCH_PROOF` و`REJOIN_ACK` و`REJOIN_CONFIRM` و`REJOIN_READY`، وأول `MSG_RECV` بـ `msg=DATA` و`result=OK` بعدها؛ زمن الاستعادة = وقت أول DATA ناجحة ناقص وقت حدث الإقلاع.

## 3. إعادة تشغيل والمسار البديل شغّال — `s3_restart_alt_path`

1. `kill -9` على B والمسار A-C-D-E بيشتغل، وبعدها B يرجع.
2. المتوقع: التبديل للمسار البديل، وعودة B، والمسار يفضل سليم بعد عودته.
3. الأحداث: `RREP` من C و D، و`MSG_SEND` بـ `msg=DATA` بـ `peer=C` من A ثم `peer=D` ثم `peer=E`؛ وبعد `REJOIN_READY` بتاع B أسطر DATA جديدة تثبت المسار اللي اتبنى من جديد.

## 4. replay من جيل قديم — `s4_replay_old_epoch`

1. إعادة إرسال حزمة قديمة (بـ HMAC صحيح من epoch قديم) بعد اعتماد epoch جديدة.
2. المتوقع: DROP و`MSG_DROP`، ومفيش أي تأثير على المسار.
3. الأحداث: `MSG_DROP` بـ `result=FAIL` و`reason=EPOCH_MISMATCH` (أو `HMAC_FAIL` لو الحزمة اتعدّلت)، وبعدها صفر `RERR` وDATA لسه بتوصل.

## 5. ادعاء epoch مزوّر — `s5_forged_epoch`

1. عقدة تدّعي epoch أعلى من غير proof صحيح (أو بـ proof غلط).
2. المتوقع: `EPOCH_NACK`، ومفيش تغيير في `accepted_epoch` عند الجار.
3. الأحداث: `MSG_RECV` بـ `msg=EPOCH_NACK` و`result=FAIL` (reason من القسم 6: `STALE_EPOCH` أو `REPLAY`)، وصفر `REJOIN_ACK` للعقدة دي، و`state/peer_epoch.json` زي ما كان قبل السيناريو.
