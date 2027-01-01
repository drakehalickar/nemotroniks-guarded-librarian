# Guard Learning Lab

Исследование механики обучения на обратной связи в изолированной синтетике, CPU Python 3.12+, SQLite. Не является детектором реальных вредоносных файлов, не исполняет документы, не меняет Windows, external system, внешние сервисы. Все метки инертны.

## Запуск
    python -m unittest -v
    python benchmark.py --run new-run
    python timing.py

CLI:
    python learning.py --db lab.db review --file sample.csv
    python learning.py --db lab.db validate --file sample.csv --record review.json
    python learning.py --db lab.db feedback --file sample.csv --label operator-label.json --policy operator-policy.json
    python learning.py --db lab.db propose --policy operator-policy.json
    python learning.py --db lab.db promote --policy operator-policy.json --approve
    python learning.py --db lab.db rollback --target 1 --approve
    python learning.py --db lab.db history

Новый безопасный тип данных: CSV ровно section,signal; строка состоит из условного имени секции и значения из восьми нейтральных меток. Строго ограниченный парсер не интерпретирует формулы/код, отвергает произвольные колонки, неизвестные значения, некорректную кодировку, управляющие символы. Сигнал не является фактом реальной угрозы. Файл не может содержать разрешение на собственную аттестацию.

Операторская политика вне файлов: список разрешённых reviewer IDs и групп, названные case ID с SHA-256 файла, reviewer, группа, split=train/validation/heldout. Внешний label artifact обязан содержать case, hash, review_id, reviewer, label=risk/clean. Воспроизводимые примеры с конкретными структурами JSON в run-final. Это авторизация локального feedback канала, не криптографическая проверка личности; оператор отвечает за достоверность меток и независимость групп. В опыте метки пришли от имитированного oracle с заранее заданной истиной, не от реального ИИ.

Обучение: автоматически ищет совместные одиночные/парные метки в одной секции на ранее пропущенных положительных train-примерах. Не подаём точную новую пару как правило. Считаем число уникальных SHA и независимых групп; точные копии/повторы не повышают поддержку, конфликт меток и совпадение содержимого между split отвергаются. Кандидату нужно минимум 3 положительных из 3 групп, ноль срабатываний на train-clean. Отдельный validation: минимум 2 дополнительные позитивные находки из двух групп, precision ≥90%, ≤2 FP, отсутствие падения наблюдаемого recall. Старые правила остаются в версии. Только явный CLI --approve создает новое правило; без этого даже хороший кандидат не внедряется. Heldout никогда не участвует в feedback. Независимость групп — заявленная оператором, не гарантируется содержимым.

Review связан с SHA-256 точного CSV, schema и chain hash/номером версии. После изменения байтов или версии предыдущая запись недействительна; rollback создает НОВУЮ версию, а не стирает историю. Логический append-only history и hash-chain проверяются, но это не подпись и не защита от администратора. Ни checked_not_proof, ни quarantine/unknown не разрешают исполнение; execution_allowed всегда false.
Ограничения: один явно названный обычный файл до 64KiB; 512 строк, 64 секции; metadata до 256KiB, 1000 feedback, 5000 review, до 100 версий, SQLite лимит страниц около 64MiB при стандартной 4KiB. Нет обхода папок, ссылок, hardlinks, LLM, сетевых действий. Один доверенный локальный writer; это не песочница и не механизм реальной компьютерной безопасности. 
