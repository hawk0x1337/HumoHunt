# Матрица обзора исходников

41 собственный Python-файл в src, scripts и tests. Для модулей ниже указан рассмотренный контракт или тестовый инвариант. Общая проверка — Ruff и mypy. Тестовые строки проверены pytest, за исключением двух smoke на реальных хранилищах. Для загрузчиков внешних ресурсов проверялся код, сетевые операции не выполнялись. Указанные открытые ограничения требуют отдельной проверки.

| Путь | Обзор, риск, связанная находка и действие |
|---|---|
| src/humohunt/__init__.py | Версия через metadata с обработкой отсутствия пакета |
| src/humohunt/api/__init__.py | Описание HTTP-пакета |
| src/humohunt/api/__main__.py | Аргументы host/port, отдельный exit 2 до настройки логов, запуск Uvicorn |
| src/humohunt/api/app.py | Lifespan закрывает checker, shield сохраняет общий раунд при отмене запроса. HUMO-008, исправлено |
| src/humohunt/core/__init__.py | Пространство имён общих служб |
| src/humohunt/core/config.py | SecretStr, валидация production, кеш настроек процесса. Ошибки очищаются от входных значений |
| src/humohunt/core/errors.py | Иерархия ошибок конфигурации. StorageUnavailableError остаётся без вызовов |
| src/humohunt/core/logging.py | Рекурсивное маскирование, ограничение глубины. Список коллекции создаётся перед срезом, учитывать при анализе памяти |
| src/humohunt/core/telemetry.py | Регистрация общего провайдера, экспорт по настройке. Инициализация рассчитана на один старт процесса |
| src/humohunt/data/__init__.py | Описание границы обработки данных |
| src/humohunt/data/model.py | Контракты результатов, evidence ID, ограниченный сырой фрагмент в карантине. HUMO-001, требуется политика приватности |
| src/humohunt/data/ndjson.py | Ограниченные порции, полный хеш, карантин, чтение до следующей строки. HUMO-003–007 проверены регрессиями |
| src/humohunt/data/ocsf/__init__.py | Загрузка встроенных схем и проверка типов. Кешированные словари общие между вызовами |
| src/humohunt/data/pipeline.py | Владение накопленной партией, две стадии, дубль сохраняет номер строки. HUMO-002 открыт |
| src/humohunt/data/timeline.py | Медиана и разброс для коррекции времени хоста. Требуется состояние всей партии, HUMO-002 |
| src/humohunt/data/windows/__init__.py | Пространство имён Windows-мапперов |
| src/humohunt/data/windows/mapping.py | Маршрутизация по каналу и EventID, маскирование явных аргументов. HUMO-001 частично закрыта |
| src/humohunt/data/windows/times.py | Выделение часового пояса и дробных секунд, ValueError приводит к отсутствующему времени |
| src/humohunt/data/windows/values.py | Проверка radix PID, нормализация GUID и схемы хешей |
| src/humohunt/storage/__init__.py | Назначение адаптеров хранилищ |
| src/humohunt/storage/health.py | Таймаут соединения/чтения ClickHouse, acquisition Neo4j, connect/statement timeout PostgreSQL. Закрытие ресурсов в finally или контексте. HUMO-008 закрыта в checker |
| scripts/build_otrf_fixtures.py | Проверяет хеш ZIP и число членов, формирует детерминированную выборку. Читает доверенный по хешу архив целиком |
| scripts/fetch_otrf.py | Ограничивает загрузку 50 МиБ и сверяет SHA до извлечения. Разрешены JSON-члены без разделителей пути |
| scripts/gen_env.py | Независимые token_urlsafe, маски CI, эксклюзивное создание без --force. HUMO-009 исправлено |
| scripts/images.py | safe_load Compose, проверка SHA действий и образов. Сетевой режим updates использует HTTPS и таймаут |
| scripts/normalization_report.py | Закрывает поток каждого файла, агрегирует два разных знаменателя, путь вывода задаёт оператор |
| tests/conftest.py | Очищает HUMOHUNT_* и меняет cwd для unit. При integration=1 сохраняет конфигурацию стенда |
| tests/integration/test_storage_smoke.py | Проверяет реальные три драйвера и /ready, запуск отложен до доступности Compose |
| tests/adversarial/test_t12_log_forging.py | Синтетические строки и property-тест проверяют один JSON-объект на вызов |
| tests/adversarial/test_t12_t13_ingestion.py | Счётчики карантина и восстановление после ошибочной строки, проверка маппера и глубины |
| tests/adversarial/test_x1_secret_leakage.py | Проверяет отсутствие секретов в ошибках и структурных логах. Ограниченность вывода не измеряет пиковую память |
| tests/unit/test_api.py | Успех, ошибки, таймаут и конкурентные обращения. Отказ на loopback не заменяет успешное соединение |
| tests/unit/test_readiness_lifecycle.py | Закрытие активного checker, восстановление, HTTP-нагрузка с удержанием драйвера. HUMO-008 |
| tests/unit/test_config.py | Изоляция production/test, вложенные переменные и отказ при неверном порте |
| tests/unit/test_logging.py | Проверяет редактирование, длину значений и однострочный JSON |
| tests/unit/test_deploy_config.py | Проверки закрепления образов, healthcheck и повторной генерации секретов. HUMO-009 |
| tests/unit/data/test_command_privacy.py | Один сквозной случай явного пароля, требуется расширение покрытия HUMO-001 |
| tests/unit/data/test_metrics.py | Сопоставляет число строк, уникальные события, дубли и два знаменателя |
| tests/unit/data/test_ocsf_and_values.py | Сверяет UID, профили, идентификаторы и варианты временных меток |
| tests/unit/data/test_otrf_real.py | Сверяет хеши фикстур, offsets, дубли и схемы; представительность выборки ограничена |
| tests/unit/data/test_reader_contract.py | Проверяет смешанное повреждение UTF-8, лимиты, CRLF и полноту SHA. HUMO-003–007 |
