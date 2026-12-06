# Измерения Phase 03

В каждой ячейке сначала исходный результат, затем потоковый. Память в МиБ. Полные значения, размер входа и выхода, SHA-256 последовательности событий и счётчики лежат в benchmarks/results.

| Политика | Строк | Время, с | CPU, с | Пиковый RSS | Строк/с |
|---|---:|---:|---:|---:|---:|
| STANDARD | 1000 | 0,45 / 0,24 | 0,23 / 0,25 | 42,5 / 37,6 | 2211 / 4235 |
| STANDARD | 10000 | 2,09 / 2,36 | 2,05 / 2,25 | 95,4 / 38,0 | 4789 / 4241 |
| STANDARD | 100000 | 23,00 / 23,23 | 22,64 / 22,80 | 625,2 / 45,6 | 4348 / 4304 |
| STRICT | 1000 | 0,30 / 0,21 | 0,30 / 0,20 | 42,2 / 37,8 | 3282 / 4750 |
| STRICT | 10000 | 2,76 / 2,13 | 2,70 / 2,06 | 93,1 / 38,2 | 3621 / 4689 |
| STRICT | 100000 | 27,77 / 30,84 | 27,20 / 29,97 | 600,1 / 46,2 | 3601 / 3242 |

Во всех шести парах совпали число результатов и SHA-256 последовательности событий. На 100000 строк — 75790 событий, 18946 дублей, 5264 записи карантина. Миллион коротких ошибочных записей обработан за 42,74 с с пиком RSS 37,9 МиБ, потеря 0. Дополнительный прогон STANDARD на миллионе уникальных событий при max_unique=1000000 занял 409,47 с (371,95 с CPU, 2442 строки/с, пик 161,7 МиБ). Приняты все события, дублей и карантина 0. Во время части прогона параллельно выполнялся pytest. Сравнение с материализацией на этом масштабе не выполнялось. Два дополнительных потоковых повтора на 100000 смешанных строк дали 32,57 и 34,66 с, CPU 31,16 и 33,06 с, 3070 и 2885 строк/с, пик 46,6 МиБ в обоих. Размер выхода, счётчики и SHA-256 событий совпали с исходным API. JSON сохранён в benchmarks/results/verify-*.json. В отдельном запуске tracemalloc пик на 1000 строк составил 463463 байта. Для шести типичных полей медиана пяти серий по 20000 вызовов sanitize_record составила 0,453 с до изменения и 0,231 с после. Это микрозамер STANDARD.

## Phase 04.1 synthetic sensor

Two repeated runs per privacy mode and policy. Each run delivers 300 Security XML fixtures from tests/test_sensor.py with distinct EventRecordID values, an immediate timestamping sink and a fresh checkpoint directory. Measure wall and CPU time around collect. Measure acknowledgment latency from generator yield to sink entry. Input is demand-driven with no configured arrival rate. The sample ran around the final regression run, so host load was not controlled.

| Mode | Batch | EPS | CPU s | P50 ms | P95 ms | P99 ms |
|---|---:|---:|---:|---:|---:|---:|
| STANDARD | 1 | 125.8–178.4 | 1.125–1.938 | 0.989–1.604 | 1.676–2.377 | 2.366–3.310 |
| STANDARD | 32 | 1080.6–1082.5 | 0.250–0.281 | 0.645–0.654 | 1.125–1.151 | 1.593–1.767 |
| STRICT | 1 | 119.5–135.0 | 1.625–1.641 | 1.436–1.534 | 1.947–2.204 | 2.637–3.329 |
| STRICT | 32 | 1057.7–1106.0 | 0.234–0.266 | 0.612–0.644 | 1.205–1.260 | 1.491–1.541 |

Each run received, accepted, acknowledged and checkpointed 300 events. Checkpoint writes fell from 300 to 10. Each run reported one possible gap from starting without a bookmark. EPS includes checkpoint time. Acknowledgment percentiles exclude the later bookmark commit.
Phase 04.2 scheduled two-source results and measurement limitations are recorded in PHASE_04_2_REPORT.md.
Phase 04.3 short and sustained benchmark methodology and qualification results are recorded in PHASE_04_QUALIFICATION.md.
Phase 05 identical 1000-row synthetic STANDARD streaming comparison is in benchmarks/results/phase05-before.json and phase05-after.json. Both runs emitted 759 events, 53 quarantine records and 188 duplicates. Wall time 0.282 to 0.300 s, CPU 0.266 to 0.297 s, peak working set 39,628,800 to 39,661,568 bytes. Single runs, no variance estimate.
Phase 05.1 repeated comparison at 1k, 10k and 100k rows is recorded in PHASE_05_QUALIFICATION.md and the phase051 JSONL artifacts.
Phase 06 measured SQLite append, verification, replay and reference delivery independently of normalization. See PHASE_06_REPORT.md and benchmarks/results/phase06-final-spool.jsonl.
Phase 06.1 measured the admission/reserve implementation under three 10,000-record trials and a separate 128 KiB near-capacity recovery. See PHASE_06_QUALIFICATION.md.
Phase 06.2 isolated comparison did not reproduce the historical slowdown. Final median 7,169 durable EPS on 10,000 records. See PHASE_06_FINALIZATION.md and the phase062 results.
