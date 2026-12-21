# WATER 1.0 руководство аналитика

Команды `threadpool.*` являются коротким публичным интерфейсом над проверенным
runtime `v0.11.0`. Они не меняют логику разбора, выбора профиля или оценки.

## Назначение

WATER, или Windows Asynchronous Thread-Pool Evidence Reconstruction,
анализирует пользовательские Windows Thread Pool
в дампе RAM. Инструмент восстанавливает `TP_WORK`, `TP_TIMER`, `TP_WAIT` и
`TP_IO`, проверяет структурную целостность, строит доказательные связи и
выполняет ограниченный неисполняющий анализ первых инструкций callback.

Инструмент предоставляет четыре подробных представления, одну компактную
сводку и одну безопасную диагностическую команду:

| Представление | Вопрос |
|---|---|
| `Objects` | Какие Thread Pool объекты присутствуют и куда указывают callbacks? |
| `Integrity` | Какие связи отсутствуют, противоречат друг другу или неполны? |
| `Graph` | Как процесс, пул, объект, очередь, файл и callback связаны в RAM? |
| `CallbackFlow` | Куда ведут первые однозначные переходы callback? |
| `ProfileInfo` | Какая точная зарегистрированная identity выбрана и какими признаками это подтверждено? |
| `Summary` | Сколько объектов и приоритетных находок обнаружено и что проверять первым? |

## Поддерживаемая область

Обычный runtime поддерживает девять зарегистрированных Windows x64 identities:

- Windows 10 Pro 22H2 `19045.2965`;
- Windows 10 Pro 22H2 `19045.6456`;
- Windows 11 client `26100.9711`;
- Windows 11 Enterprise LTSC 2024 build `26100`, точная identity;
- Windows 11 Pro `26200.9974`;
- Windows 11 Pro `26300.9974`;
- Windows Server 2022 build `20348`, точная identity;
- Windows Server 2025 release build `26100`, точная identity;
- Windows Server 2025 `26100.33822`, отдельная no-public-PDB identity.

Поддержка означает совпадение kernel build/product scope и полной native
`ntdll.dll` PE/RSDS identity. Один номер build не является достаточным.
Неизвестные и неоднозначные identities отклоняются до разбора объектов.

Важно: adaptive уже используется проектом, а не существует только как план.
Шесть из девяти зарегистрированных `ProfileID` имеют префикс `adaptive-`.
Это означает, что их layouts сначала были получены отдельным адаптивным
исследованием, затем проверены на RAM-дампах и только после всех gates стали
обычными точными профилями. При расследовании такой профиль используется
автоматически; аналитику не нужно включать специальный флаг.

## Подготовка дела

Сначала выполните [инструкцию установки](../GETTING_STARTED.md).
README релиза создаёт отдельные установочную и проверочную копии, окружение
и переменные `RUN_DIR`, `RELEASE_DIR`. Продолжайте в той же оболочке.

Пример переменных:

```bash
PROJECT="$RELEASE_DIR"
DUMP="/cases/case-001/memory.raw"
RESULTS="/cases/case-001/threadpool-results"
VOL="$RUN_DIR/venv/bin/vol"
PLUGIN_DIR="$PROJECT/volatility3_plugins"

mkdir -p "$RESULTS"
export PYTHONDONTWRITEBYTECODE=1
```

Сначала зафиксируйте исходный образ:

```bash
sha256sum "$DUMP" > "$RESULTS/memory.sha256"
python3 -c 'from volatility3.framework import constants; print(constants.PACKAGE_VERSION)' \
  > "$RESULTS/volatility-version.txt"
```

На macOS вместо `sha256sum` можно использовать:

```bash
shasum -a 256 "$DUMP" > "$RESULTS/memory.sha256"
```

## Проверка базового Windows-слоя

```bash
"$VOL" -f "$DUMP" windows.info
"$VOL" -f "$DUMP" windows.pslist
"$VOL" -f "$DUMP" windows.psscan
```

Если `windows.info` не работает, сначала необходимо исправить построение слоя
или доступ к символам. Плагин не заменяет базовую модель Windows в Volatility.

До разбора объектов сохраните решение точного selector:

```bash
"$VOL" \
  -r json \
  -p "$PLUGIN_DIR" \
  -f "$DUMP" \
  threadpool.ProfileInfo \
  > "$RESULTS/profile-info.json"
```

Команда выдаёт ровно одну строку: статус, машинную причину, простое
`Explanation`, безопасный следующий шаг `RecommendedAction`, `ProfileID`,
источник процессов, kernel build/product и PE/RSDS-признаки native
`ntdll.dll`. Поле `SafetyBoundary` подтверждает, что Thread Pool объекты не
разбирались. К четырём анализаторам переходят только после
`Status: Supported`.

## Summary: компактная сводка

```bash
"$VOL" -r json -p "$PLUGIN_DIR" -f "$DUMP" \
  threadpool.Summary --min-risk info \
  > "$RESULTS/summary.json"
```

Одна строка показывает число проверенных процессов, объектов каждого типа,
распределение уровней риска, максимальный score и PID, до пяти самых частых
причин риска и активные фильтры. `Summary` агрегирует тот же точный поток, что и `Objects`,
и не является вердиктом о вредоносности или заменой подробным доказательствам.

## Objects: полный инвентарь

```bash
"$VOL" \
  -r json \
  -p "$PLUGIN_DIR" \
  -f "$DUMP" \
  threadpool.Objects \
  --min-risk info \
  > "$RESULTS/objects-all.json"
```

`Objects` отвечает на вопросы:

- какие процессы содержат Thread Pool объекты;
- какой тип имеет объект;
- через какой корень он найден;
- присутствует ли он в `PoolObjectList`;
- какому пулу принадлежит;
- где находится callback и context;
- относится ли callback к загруженному модулю;
- является ли его память private, executable, writable или dirty;
- связан ли объект с Wait, File completion или IOCP;
- какие причины сформировали risk score.

Быстрый triage High/Critical:

```bash
"$VOL" \
  -r json \
  -p "$PLUGIN_DIR" \
  -f "$DUMP" \
  threadpool.Objects \
  --min-risk high \
  > "$RESULTS/objects-high-critical.json"
```

Уровни риска:

| Score | Level |
|---:|---|
| 0 | Info |
| 1–29 | Low |
| 30–59 | Medium |
| 60–84 | High |
| 85–100 | Critical |

Risk level — это triage, а не verdict о вредоносности.

## Анализ конкретного процесса

```bash
PID=4240

"$VOL" \
  -r json \
  -p "$PLUGIN_DIR" \
  -f "$DUMP" \
  threadpool.Objects \
  --pid "$PID" \
  --min-risk info \
  > "$RESULTS/$PID-objects.json"
```

## Integrity: структурная проверка

```bash
"$VOL" \
  -r json \
  -p "$PLUGIN_DIR" \
  -f "$DUMP" \
  threadpool.Integrity \
  --pid "$PID" \
  --min-risk info \
  > "$RESULTS/$PID-integrity.json"
```

Основные findings:

- `absent_from_pool_object_list`;
- `multi_root_observation`;
- `owning_pool_mismatch`;
- `owning_pool_unavailable`;
- `vfuncs_unavailable`;
- `type_identity_unverified`;
- `callback_unavailable`;
- `iocp_chain_incomplete`;
- `file_completion_chain_incomplete`;
- `wait_completion_chain_incomplete`;
- `external_wait_direct`;
- `no_structural_integrity_anomaly`.

Integrity сообщает наблюдаемое состояние структуры. Отдельный finding не
должен автоматически интерпретироваться как атака.

## Graph: доказательные связи

```bash
"$VOL" \
  -r json \
  -p "$PLUGIN_DIR" \
  -f "$DUMP" \
  threadpool.Graph \
  --pid "$PID" \
  --min-risk info \
  > "$RESULTS/$PID-graph.json"
```

Graph содержит `Node` и `Edge` записи и может представить связи:

```text
Process → WorkerFactory → ThreadPool → ThreadPoolObject → Callback
Source Process → FileObject → IoCompletionPort → TP_IO
IoCompletionPort → Completion packet → TP_IO
WaitCompletionPacket → TP_WAIT
```

Это snapshot состояния RAM. Graph не доказывает историческое время создания,
создателя объекта, намерение callback или конкретный worker thread.

Экспорт из Objects JSON:

```bash
python3 -m threadpool_inspector_v09.tools.export_threadpool_graph \
  "$RESULTS/$PID-objects.json" \
  --format graphml \
  --output "$RESULTS/$PID-threadpool.graphml"

python3 -m threadpool_inspector_v09.tools.export_threadpool_graph \
  "$RESULTS/$PID-objects.json" \
  --format mermaid \
  --output "$RESULTS/$PID-threadpool.mmd"
```

## CallbackFlow: ограниченный анализ переходов

```bash
"$VOL" \
  -r json \
  -p "$PLUGIN_DIR" \
  -f "$DUMP" \
  threadpool.CallbackFlow \
  --pid "$PID" \
  --min-risk info \
  > "$RESULTS/$PID-callback-flow.json"
```

CallbackFlow:

- не исполняет анализируемый код;
- анализирует bounded prefix callback;
- использует Capstone, если он доступен;
- иначе применяет консервативный x64 entry decoder;
- распознаёт однозначные entry trampolines;
- прослеживает максимум два подтверждённых перехода;
- показывает module, VAD, file и leaf-PTE NX для целей перехода.

Он не заменяет полноценный анализ в IDA или Ghidra.

## Low-confidence режим

Структурно противоречивые кандидаты по умолчанию исключены. Для отдельного
вторичного прохода:

```bash
"$VOL" \
  -r json \
  -p "$PLUGIN_DIR" \
  -f "$DUMP" \
  threadpool.Objects \
  --pid "$PID" \
  --min-risk info \
  --include-low-confidence \
  > "$RESULTS/$PID-objects-low-confidence.json"
```

Результаты этого режима должны быть явно обозначены как low-confidence.

## Adaptive boundary

### Где adaptive уже работает

У WATER есть два разных контура, которые нельзя смешивать.

Обычный forensic-контур:

```text
дамп RAM
  → ProfileInfo
  → точная зарегистрированная identity
  → Summary / Objects / Integrity / Graph / CallbackFlow
```

Если выбранный `ProfileID` начинается с `adaptive-`, адаптивная работа уже
завершена разработчиками раньше. Для аналитика это обычный поддерживаемый
профиль с такой же строгой проверкой identity.

### Когда включается новое адаптивное исследование

Обычный `v0.11.0` никогда не подбирает похожий профиль после неизвестной
identity:

```text
дамп RAM
  → ProfileInfo
  → Unsupported identity
  → остановка до разбора Thread Pool объектов
```

Именно после этого, отдельно от обычного дела, может начаться adaptive
research workflow:

```text
точная identity дампа и модулей
  + candidate layout из символов/ограниченного disassembly
  + независимые связи в RAM
  + SHA-256 и размер именно этого дампа
  → dump-scoped adaptive result
```

### Три уровня доверия

| Уровень | Что доказано | Можно применять к новому делу? |
|---|---|---|
| `candidate` | Получены возможные offsets и type identities | Нет |
| `dump-scoped` | Candidate согласован с независимыми связями одного конкретного дампа | Нет, только к этому дампу |
| `registered exact identity` | Пройдены независимые positive/benign, negative-selection и cross-framework gates | Да, но только для этой точной identity |

### Как новая identity становится официально поддерживаемой

1. Сохраняются RAW SHA-256, размер дампа, acquisition metadata,
   `windows.info`, версии Python/Volatility и точные PE/RSDS identities.
2. Из точных символов и ограниченного disassembly формируется candidate.
3. Candidate обязан совпасть с несколькими независимыми отношениями в RAM:
   owning pool, списками, `VFuncs`, callback/context и Wait/File/IOCP цепями.
4. Результат привязывается к одному дампу и ещё не объявляется совместимостью.
5. Stable и develop Volatility должны дать одинаковые строки, порядок, JSON и
   ожидаемые отказы.
6. Нужны два независимых positive capture, отдельный benign capture и тесты
   mixed, duplicate и mismatched identities.
7. Только финальный registration gate добавляет exact identity в обычный
   selector.

Таким образом, адаптивность не означает «попробовать угадать offsets». Она
означает безопасно превратить неизвестную identity в проверенный профиль,
сохранив доказательства каждого шага. Dump-scoped успех не означает поддержку
всей версии Windows.

### Что делать аналитику при `Unsupported identity`

Сохраните `profile-info.json`, stderr, SHA-256 дампа, `windows.info`, версии
инструментов и identities `ntdll.dll`, `KERNEL32.dll`/`KernelBase.dll`. Не
подставляйте профиль соседнего build. Если дело оправдывает добавление
поддержки, передайте эти материалы в отдельный adaptive workflow, подробно
описанный в [`ADAPTIVE_WORKFLOW.md`](ADAPTIVE_WORKFLOW.md).

## Интерпретация сильной находки

Сильный кандидат на скрытое выполнение может выглядеть так:

```text
ObjectType: Wait
Provenance: WaitCompletionPacket
PoolObjectList: отсутствует
CompletionDirectRelation: External
CallbackModule: отсутствует
CallbackPrivate: Yes
CallbackProtection: PAGE_EXECUTE_READWRITE
CallbackDirty: Yes
RiskLevel: Critical
FlowSignals: entry_trampoline
FirstTargetPrivate: Yes
FirstTargetLeafPteExecutable: Yes
```

Корректный вывод:

> В процессе найден TP_WAIT, восстановленный через WaitCompletionPacket и
> отсутствующий в основном списке пула. Callback расположен в private RWX-памяти
> с наблюдаемым dirty-флагом, не относится к загруженному модулю и через entry
> trampoline указывает на другую исполняемую private-страницу. Факт
> выполнения этим наблюдением не установлен.

Это всё ещё требует корреляции с другими артефактами.

## Корреляция с Volatility

```bash
"$VOL" -f "$DUMP" windows.malfind --pid "$PID"
"$VOL" -f "$DUMP" windows.vadinfo --pid "$PID"
"$VOL" -f "$DUMP" windows.dlllist --pid "$PID"
"$VOL" -f "$DUMP" windows.handles --pid "$PID"
"$VOL" -f "$DUMP" windows.threads --pid "$PID"
"$VOL" -f "$DUMP" windows.netscan
```

WATER показывает механизм Thread Pool и его связи, но не должен
быть единственным доказательством вредоносности.

## Ограничения

- Анализируется состояние на момент захвата RAM, а не исторический timeline.
- Перезаписанные или отсутствующие страницы восстановить невозможно.
- Ноль строк не доказывает отсутствие прошлой Thread Pool активности.
- Dirty page сама по себе не доказывает атаку.
- Отсутствующий VAD может быть следствием неполного дампа.
- `Unscored` не означает benign.
- Плагин не проверяет цифровую подпись callback-модуля.
- Плагин не устанавливает автора, семейство malware или намерение callback.
- Неизвестные Windows identities не поддерживаются автоматически.

## Минимальный комплект материалов дела

```text
memory.sha256
volatility-version.txt
objects-all.json
objects-high-critical.json
PID-objects.json
PID-integrity.json
PID-graph.json
PID-callback-flow.json
PID-threadpool.graphml
commands.txt
analyst-report.md
```

В отчёте должны быть указаны SHA-256 образа, версия Volatility, версия плагина,
полная команда, PID, object address, provenance, callback, VAD attributes,
risk reasons, integrity findings, flow targets и ограничения вывода.
