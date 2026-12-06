# Журнал аудита от 3 декабря 2026

**Обновление Phase 03.** HUMO-002 исправлена для stream_windows_ndjson и штатного CLI при соблюдении контракта неизменяемого файла и лимитов состояния. Старый normalize_windows_ndjson материализует полный результат. Сравнение памяти и границы утверждения приведены в PERFORMANCE_REPORT.md.

Основная разработка ведётся в HumoHunt. HAWK содержит отдельную панель расследований и собственные модели событий. Перенос панели требует проверки изоляции арендаторов и согласования схем данных. Результаты ниже относятся к нормализации Windows в HumoHunt.

| ID | Уровень | Расположение | Причина и последствия | Исправление и проверка |
|---|---|---|---|---|
| HUMO-001 | High | src/humohunt/data/windows/mapping.py, исходные строки 127 и 236 | Функция clean удаляла пробелы и значения-заполнители. Аргументы процессов с явно указанным паролем или токеном попадали в поле OCSF cmd_line. | Для распознаваемых имён секретов маскируется вся командная строка, включая аргументы родителя Sysmon. Регрессия tests/unit/data/test_command_privacy.py подаёт синтетическую запись через штатный конвейер. Тест прошёл. Произвольные позиционные секреты, исходные данные и карантин требуют отдельной политики. |
| HUMO-002 | Medium | src/humohunt/data/pipeline.py, строки 98–142 | Конвейер накапливает события, карантин и данные коррекции часов в памяти в течение обработки входа. Крупный файл повышает пиковое потребление памяти. | Открыто. Измерить RSS на последовательно увеличиваемых синтетических файлах. Ввести ограничение объёма партии с сохранением идентичности доказательств и корректировки времени. |

Перед изменением скопирован исходный mapping.py и проверено совпадение SHA-256. Копия расположена в recovery-20261203-214324 рядом с каталогом проекта. Исходный ZIP HAWK имеет SHA-256 D69FE02824F90B97BCB28E99BA6B0EE7DDE50B2CC8C1B53C9071068CB517D2B8.

Для выпуска остаются открыты проверки полного пути сбора событий, гарантированной доставки после перезапуска, полномочий endpoint, изоляции арендаторов и работы при заполнении диска. Данные о покрытии детектов и нагрузке на конечное устройство в рамках этой проверки отсутствуют.
## Phase 01 — границы читателя и жизненного цикла

Привязки строк относятся к состоянию после исправлений. Регрессии находятся в tests/unit/data/test_reader_contract.py. Все пять прошли в итоговом запуске.

| ID, severity | Файл и строка | Причина, наблюдаемый эффект | Исправление, проверка и статус |
|---|---|---|---|
| HUMO-003 Medium | data/ndjson.py:95 | Неположительный размер передавался в readline. Нулевой/отрицательный размер нарушал контракт ограниченного чтения. | Проверка до первого чтения. test_invalid_limit_preserves_stream подтверждает сохранение позиции. Закрыто. |
| HUMO-004 Low | data/ndjson.py:117 | Эвристика поиска U+FFFD пропускала повреждение при наличии корректно закодированного U+FFFD в той же записи. | Строгое декодирование и восстановление при UnicodeDecodeError. test_mixed_encoding_damage проверяет флаг и счётчик. Закрыто. |
| HUMO-005 Medium | data/ndjson.py:123 | JSON-декодер может вернуть ValueError при превышении лимита преобразования числа. Исключение прерывало обработку следующих записей. | Ошибка конвертации изолирована в блоке json.loads. test_integer_conversion_failure_preserves_next_record проверяет карантин и номер следующей строки. Закрыто. |
| HUMO-006 Medium | data/ndjson.py:66 | Для длинных строк карантин получал SHA-256 только сохранённого префикса. Разное содержимое могло дать одинаковую ссылку на доказательство. | Инкрементальное хеширование полной строки. test_quarantine_hash_covers_whole_payload_across_chunk_boundaries сравнивает с независимым однопроходным SHA-256. Закрыто для новых результатов. Старые отчёты требуют исходного файла для пересчёта. |
| HUMO-007 Low | data/ndjson.py:66 | При длине payload ровно на лимите CRLF приводил к карантину допустимой строки. | Учёт длины после отделения окончания строки. test_payload_at_limit_accepts_crlf прошёл. Закрыто. |
| HUMO-008 Medium | src/humohunt/storage/health.py, ReadinessChecker; api/app.py, ready | Ранее timeout освобождал раунд до возврата операций старого пула. | Исправлено. Счётчик активных драйверов живёт дольше HTTP-дедлайна, запросы разделяют одну задачу ожидания. Регрессии test_readiness_lifecycle.py проверили 100 и 1000 запросов и остановку checker. |
| HUMO-009 Medium | scripts/gen_env.py, main, запись .env | Между проверкой существования и записью другой процесс мог создать файл. Обычный write_text перезаписывал новые учётные данные. | Исправлено. Без --force используется эксклюзивное создание. test_secret_generator_exclusive_create моделирует устаревший результат exists и проверяет сохранность данных конкурирующего писателя. |

HUMO-001 сохраняет статус частичного исправления. HUMO-002 остаётся открытой. Проверка дедлайна HTTP сама по себе не подтверждает завершение рабочих потоков.
## Проверка приватности 4 декабря 2026

HUMO-001 (High) частично исправлена. Обработка распознаваемых строк применяется до маппинга и извлечения времени, включая аргументы родительского процесса. STRICT удаляет произвольные командные строки. STANDARD сохраняет риск немаркированного позиционного секрета. Низкоуровневый ParsedLine содержит исходный словарь, доступ к которому предполагает доверенный код.

HUMO-010 (High) исправлена в новых результатах. Ранее два производителя карантина копировали фрагменты входной записи в raw_excerpt при ошибках чтения и маппинга. В data/ndjson.py и data/pipeline.py все ветви теперь возвращают пустой фрагмент. Регрессии test_privacy_policy.py проверяют сериализацию повреждённых и слишком длинных записей. Исторические выгрузки требуют отдельного контроля доступа.
Phase 04 retains HUMO-001 for STANDARD. Real Security and Sysmon subscription validation is blocked on the current host. See SENSOR_SECURITY_MODEL.md.
HUMO-011 (Informational) records the per-event checkpoint synchronization cost. Optional batching reduces writes while permitting bounded replay. See PHASE_04_FINALIZATION.md.
Phase 04.3 preserves the prior HUMO findings. Runtime observations use bounded counters and timestamps, and native validation remains a release gate.
HUMO-012 (Low) records false inbound classification for missing or unrecognized Sysmon Initiated values and missing endpoint range/format validation in data/windows/mapping.py. Fixed by omitting invalid fields and producing fixed quality flags. Covered by test_network_maps_invalid_values_to_explicit_quality.
HUMO-013 (Medium), sensor.py project: standard live Security 1102 XML lost the clearing subject because only EventData was projected. Fixed by explicit namespace-aware UserData extraction, verified in the two synthetic 1102 differential cases.
HUMO-014 (Medium), privacy.sanitize_record and data.pipeline._finish_record: STRICT discarded minimal unknown-channel and privacy-restricted 4688 evidence. Corrected with a fixed channel mask and a narrow unmapped fallback. Tested without releasing raw values or invalid OCSF.
Phase 06 adds an explicit durable sink to the previously documented stdout-only handoff. No prior vulnerability was assigned solely for the absence of an opt-in storage feature. HUMO-001 remains open.
HUMO-017 records absent rollback-disk accounting and acknowledgment headroom in Phase 06 SQLite ingestion. Phase 06.1 adds conservative admission and reserved pages. Actual filesystem exhaustion and the full multi-consumer reserve envelope remain unqualified.
