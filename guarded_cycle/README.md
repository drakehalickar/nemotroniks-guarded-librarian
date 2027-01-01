# Guarded Knowledge Cycle

Локальный связанный эксперимент (CPU, Python 3.12, SQLite/FTS5). Не установлен в Windows или основную систему; нет автозапуска, сети, модели или выполнения документа. Только ранее публичные технические документы и безопасная искусственная маркерная синтетика.

## Запуск
    python -m unittest -v
    python benchmark.py --run fresh-synthetic
    python audit_run.py


Для одного явно поданного scope:
    python guarded_cycle.py --workspace archive --scope example --bundle bundle --manifest manifest.json --guard-policy guard.json --operator-policy operator.json refresh
    python guarded_cycle.py --workspace archive --scope example --bundle bundle --manifest manifest.json --guard-policy guard.json --operator-policy operator.json answer "valve rate"
    python guarded_cycle.py --workspace archive --scope example --bundle bundle --manifest manifest.json --guard-policy guard.json --operator-policy operator.json provisional "valve rate"
    python guarded_cycle.py --workspace archive --scope example --bundle bundle --manifest manifest.json --guard-policy guard.json --operator-policy operator.json search "SQLite"

Все файлы политики/манифеста должны быть вне bundle, workspace — отдельная папка не внутри bundle и не его родитель. Никакого сканирования других каталогов. manifest.json: {"members":["claim.txt","note.txt"],"edges":[["claim.txt","note.txt"]]}. Только явные простые .txt (Markdown можно хранить .txt, оригинальные байты сохраняются). Guard policy: {"version":"demo","rules":[["MARKER_AMBER"],["MARKER_BLUE","MARKER_CYAN"]]}. Искусственные метки не представляют реальные угрозы.
Операторская политика: {"scope":"example","review_id":"<exact review id>","knowledge":{"rules":[{"name":"claim.txt","hash":"<SHA256>","group":"publisher-a","keys":["valve rate"]}]},"sources":{}}. review_id можно узнать из отдельного review guard.py либо предварительного refresh с пустыми правилами. После изменения политики повторить refresh. Источник/лицензия в sources — объявленная метаинформация с точным hash, не доказательство права. Внешняя политика должна быть защищена оператором, а не разрешена документом.

## Границы
Guard → immutable in-memory snapshot → SQLite staging (передаются те же bytes, не открывается изменившийся path) → исходный библиотекарь FACT/FTS5 → проекция provenance cycle → indexed read-only answer. checked_not_proof разрешает только ограниченное чтение/разбор; не разрешает исполнять, не объявляет достоверность. unknown или quarantine блокирует весь scope, не делает новые staging записи. Предфильтр выделяет входы на статическую проверку меток. Интегрированная копия адаптирована для корректного UTF-8 (вместо исходного ASCII-only); контрольные байты и битая кодировка удерживаются. Это не проверка реального кода.
Для verified нужны scope, review_id (состав/граф/версия+правила+байты), хеш файла, ключ и необходимое число независимых разрешённых групп; конфликт блокирует ответ. При устаревшей политике сохраняются лишь pending, никакого автоматического доверия. Один и тот же хеш, заявленный разными группами, не даёт независимого подтверждения. Документ не может повысить себе полномочия. Ревизии и исключенные члены сохраняются в истории, но не входят в активный индекс. 
Read-only answer/provisional/search повторно фиксируют точные байты перечисленных членов, актуальность внешней политики и состояние стадий. FTS search использует индекс только по текущим членам, перепроверяет оригинальный span и lineage, возвращает не более 5 фрагментов, всегда untrusted_data_only. Exact answer перепроверяет evidence closure, возвращает verified только в смысле подтверждения внешней политикой, не объективную истину. Любой исход execution_allowed=false.
Guard audit.db/guard.db хранит события и lineage; staging.db — оригиналы, index.db — карту. Прерванный refresh до завершения оставляет durable processing/not_checked. Повтор идемпотентен. Межпроцессный writer lock CLI, query держит read transaction на guard state. Базы в одном scope, данные соседних scope не читаются. Временная гонка изменения файла после захвата: ответ относится только к захваченному снимку, не к будущим байтам; не дает права исполнения. Нет OS sandbox, цифровых подписей, абсолютной защиты от администратора или конкурентной подмены путей; только границы данного процесса. 
64 файла/1MiB/128KiB на файл, 256 ребер, мягкие 5с на захват, до 1000 задач, 15с на staging batch, до 10000 поступлений/claims и 64MiB снимков в проекции, SQLite лимит страниц около 256MiB на БД, временные журналы отдельно. Не сканирует Windows или другие проекты. Никакой фоновой службы. Для real-world security потребуется отдельная проверка, независимые опоры и штатные инструменты ОС, но эта работа их не заменяет.

## Явное разрешение конфликта и authority (новый эксперимент)
Старый конфликт без resolution остается conflict. Новый status=resolved — только выбранное оператором значение в точном контексте; dissent сохранен. Оно требует явного signed-like HMAC policy envelope, точных record refs и живых предков supersession. Внешний operator JSON содержит knowledge.resolutions, resolution_heads, revoked_resolution_ids и resolution_auth; authorization аутентифицирует весь scope policy. Файлы authority/anchor/binding остаются локально и защищаются правами владельца. --authority указывает на локальный trust root вне bundle/workspace. Для безопасного воспроизведения не требуется составлять ключ вручную: benchmark_authority.py генерирует эфемерный синтетический ключ в отдельной временной папке, использует тот же CLI, удаляет ключ при завершении. Формат и примеры структуры — в test_resolution.py; helper authority.sign предназначен для доверенного локального оператора, не доступен как endpoint внутри guarded CLI.

    python benchmark_authority.py --output authority-trace.json

HMAC-SHA256 shared-secret НЕ публичная подпись и не проверка реальной личности. Отдельный HMAC anchor фиксирует принятый sequence и ledger digest, binding блокирует downgrade зарегистрированной области; повтор старого envelope и откат трех DB при intact anchor отклоняются. При утрате/подмене доверенных ключей или согласованном откате anchor/binding/archive гарантий нет. Право исполнения не возникает при любых статусах. Ordinary unsigned staging не заменен в никогда не enrolled области.
