# Архитектура HumoHunt

С Phase 03 normalization_report использует data.streaming с двумя проходами по неизменяемому файлу. Библиотечный data.pipeline сохраняет пакетный интерфейс. Контракты и измерения описаны в STREAMING_PIPELINE.md и PERFORMANCE_REPORT.md.

HumoHunt обрабатывает экспортированные Windows-события офлайн. Отдельный процесс предоставляет служебные HTTP-пробы. Работа нормализатора не зависит от запущенного сервера. Подписка на Event Log, локальный детектор и транспорт доставки в рассматриваемом пакете отсутствуют.

```mermaid
flowchart LR
  CLI[normalization_report.py] --> P[data.pipeline]
  P --> N[data.ndjson]
  P --> W[windows.mapping]
  W --> V[windows.values]
  W --> O[data.ocsf]
  P --> T[data.timeline]
  P --> E[windows.times]
  P --> M[data.model]
  P --> O
```

```mermaid
flowchart LR
  Main[humohunt-api] --> C[core.config]
  Main --> L[core.logging]
  Main --> T[core.telemetry]
  Main --> U[Uvicorn]
  U --> A[api.app]
  A --> H[storage.health]
  H --> DB[ClickHouse / PostgreSQL / Neo4j]
```

| Модуль | Ответственность и владение состоянием |
|---|---|
| api.__main__, api.app | CLI загружает настройки, устанавливает логирование и трассировку, передаёт приложение Uvicorn. Фабрика создаёт отдельный кеш готовности на экземпляр. /health возвращает состояние процесса, /ready вызывает проверки в пуле. |
| core.config, errors | Pydantic Settings читает окружение и .env. Production требует секретов допустимой длины. get_settings кеширует первый результат. ConfigurationError используется на границе CLI. Для StorageUnavailableError вызовов в собственном коде не найдено. |
| core.logging, telemetry | Маскирование и форматирование логов действуют на процесс. OpenTelemetry устанавливает глобальный провайдер и опциональный экспортёр. Повторную инициализацию под конкуренцией отдельно не проверяли. |
| storage.health | Один ReadinessChecker на приложение владеет одним раундом. До возврата последнего драйвера новый раунд запрещён. На пробу запускается один daemon-поток. Завершение после дедлайна освобождает слот, просроченный результат отбрасывается. HTTP-запросы разделяют одну asyncio-задачу. Остановка приложения закрывает checker и пробуждает ожидающих. Зависший драйвер может оставаться активным до возврата или выхода процесса. |
| data.ndjson, model | Фрейминг бинарного потока, учёт ошибок и SHA-256. Типизированные модели описывают исходную запись, карантин, время и конечное событие. |
| windows.values, times, mapping | Нормализация PID, GUID, путей, пользователей и отпечатков. Извлечение временных свидетельств. Выбор маппера по источнику и коду события. |
| data.timeline, ocsf | Оценка смещения по хосту, выбор времени и выявление рассинхронизации. Локальные схемы OCSF 1.10.0 используются для проверки проекции. Кеш схем возвращает изменяемые словари, которые вызывающий код должен считать общими. |
| data.pipeline | Координация двух проходов, идентичность, дедупликация, карантин и метрики. Состояние партии принадлежит одному вызову. |
| Пакетные __init__ | Границы пространств имён и версия пакета. Реализация проверки схем размещена в data/ocsf/__init__.py. |
| scripts | normalization_report формирует метрики, fetch_otrf и build_otrf_fixtures готовят исследовательские данные, gen_env создаёт конфигурацию, images проверяет привязки образов. dev.ps1 и ci.sh организуют сборку и проверки. |

Сохранены независимость пакетной обработки от API, инъекция проб и изоляция ошибок отдельной записи. Основные ограничения связаны с временем жизни потоков драйверов, накоплением партии и глобальной конфигурацией библиотек наблюдаемости. Полноценная проверка конкуренции и отказа драйверов требует отдельного испытания.
Phase 04 adds an explicit foreground Windows collector. See WINDOWS_SENSOR_ARCHITECTURE.md and LIVE_PROCESSING_CONTRACT.md.
Phase 05 adds optional evidence quality metadata outside OCSF. See EVIDENCE_NORMALIZATION_CONTRACT.md.
The standing target architecture and phase allocation are defined in MASTER_ROADMAP.md. See INTEGRATION_ARCHITECTURE.md, DEPLOYMENT_PROFILES.md and PERFORMANCE_BUDGETS.md for boundary, profile and qualification requirements.
Phase 06 adds a standalone SQLite spool and vendor-neutral storage and replay contract. See STORAGE_ARCHITECTURE.md.
