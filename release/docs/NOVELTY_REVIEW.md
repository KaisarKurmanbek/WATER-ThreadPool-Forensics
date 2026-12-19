# Novelty Review of WATER

Review date: 2026-11-19.

This review separates three questions that are easy to confuse:

1. Is abuse of Windows Thread Pools new? **No.** SafeBreach publicly described
   eight PoolParty injection variants in 2023.
2. Are memory-forensic plugins for callbacks and injection new? **No.** Prior
   Volatility contest entries analyze TLS callbacks, APC injection, ETW, and
   executable memory.
3. Does the reviewed tool set already contain an offline Volatility 3 plugin
   that reconstructs Windows user-mode Thread Pool Work, Timer, Wait, and I/O
   objects, preserves their recovery provenance, relates them to callback
   memory, and exposes integrity, graph, and bounded callback-flow views?
   **No equivalent was found in the reviewed scope.**

The third statement is the defensible novelty claim. It is bounded by the
sources and snapshots below; it is not a claim that no private, unpublished,
or unindexed implementation exists.

## Review scope

### Primary source snapshots

| Source | Reviewed snapshot | What was checked | Result |
|---|---|---|---|
| [Volatility 3](https://github.com/volatilityfoundation/volatility3) | commit `77ff0b1932d77527f850c8ced01d85805ea7bf97` | 104 Python files under the Windows plugin tree; searches for PoolParty and private Thread Pool object names | No user-mode Thread Pool reconstruction plugin found. `windows.callbacks` lists kernel callbacks and notification routines, which is a different artifact class. |
| [Volatility community3](https://github.com/volatilityfoundation/community3) | commit `5ae4e232e14667277a0cc74848b87b634b4d8ad1` | All 20 Python files; the same Thread Pool searches | No equivalent plugin found. |
| [SafeBreach PoolParty](https://github.com/SafeBreach-Labs/PoolParty) | commit `77e968b35f4bad74add33ea8a2b0b5ed9543276c` | README and implementation tree | Offensive live-process proof of concept for eight injection variants, not an offline RAM reconstruction plugin. |
| [2024 Volatility Plugin Contest results](https://volatilityfoundation.org/the-2024-volatility-plugin-contest-results-are-in/) | official published results | All listed submissions | TlsCheck is the closest callback-analysis entry, but it recovers PE TLS callbacks rather than Windows Thread Pool objects. |
| [2025 Volatility Plugin Contest results](https://volatilityfoundation.org/the-2025-volatility-plugin-contest-results-are-in/) | official published results | All listed submissions | APCWatch/MalAPC are the closest injection-specific entries, but they recover APC state rather than Thread Pool queues and objects. |

The local source-tree searches used the following terms, case-insensitively:

```text
PoolParty
TP_WORK
TP_TIMER
TP_WAIT
TP_IO
FULL_TP
PoolObjectList
WaitCompletionPacket
TpWorkerFactory
```

Exact GitHub code and web searches were also performed for combinations of
`Volatility`, `Volatility 3`, `PoolParty`, `TP_WORK`, `TP_TIMER`, `TP_WAIT`,
`TP_IO`, `WaitCompletionPacket`, and `memory forensics`. These searches are
supporting discovery only: public search indexes are incomplete and changing,
so their lack of an equivalent result is not treated as proof by itself.

## Closest prior work

| Project or tool family | What it already does | Overlap | What WATER adds |
|---|---|---|---|
| SafeBreach PoolParty | Demonstrates eight ways to inject and trigger code through a live target's Thread Pool machinery. | Same Windows internals and threat family. | Read-only post-mortem reconstruction from a RAM image; it never injects code or triggers a callback. |
| Volatility `pslist`, `psscan`, `threads`, `handles`, `malfind`, `vadinfo`, `dlllist` | Recovers processes, threads, handles, executable memory, VADs, and modules. | Supplies essential surrounding evidence. | Connects concrete Work/Timer/Wait/I/O objects and completion resources to callback memory. The controlled baseline comparison shows that the standard plugins expose the pieces but not these relationships. |
| Volatility `windows.callbacks` | Lists kernel callbacks and notification routines. | Both report callback-like addresses. | Operates on user-mode Thread Pool objects inside process address spaces, not kernel notification registrations. |
| TlsCheck | Recovers and disassembles PE Thread Local Storage callbacks and can apply instruction/YARA analysis. | Offline callback inspection and bounded disassembly are adjacent capabilities. | Recovers Thread Pool scheduling objects and their queue/completion provenance; TLS callbacks are a separate PE mechanism. |
| APCWatch and MalAPC | Enumerate APC state and analyze APC-based injection evidence. | Injection-specific RAM reconstruction and callback-region correlation. | Targets Thread Pool Work/Timer/Wait/I/O rather than per-thread APC queues. |
| Live EDR and process scanners | Observe or scan a running endpoint for suspicious execution and memory. | May detect related runtime behavior or injected pages. | Works after acquisition on an offline image and preserves a reproducible, read-only evidence trail. |

## The actual technical contribution

The contribution is not one heuristic or the discovery of PoolParty. It is the
combination of the following forensic capabilities in one Volatility 3
extension:

1. Recovery of user-mode `Work`, `Timer`, `Wait`, and `Io` Thread Pool object
   types from process memory.
2. Multiple independent recovery roots with explicit provenance, including
   pool lists, timer heaps, wait completion packets, file completion context,
   and I/O completion evidence where applicable.
3. Correlation of each recovered object to callback placement, protection,
   backing, dirty state, module ownership, and bounded entry-byte analysis.
4. Separate inventory, structural-integrity, evidence-graph, callback-flow,
   and one-row summary views over the same underlying object stream.
5. Exact PE/RSDS identity selection with a fail-closed boundary before object
   parsing, rather than silently applying a nearby private layout.
6. Hash-bound positive and benign controls, stable/develop byte parity, and
   explicit limits on what a snapshot can prove.

The controlled case study demonstrates the practical distinction. Standard
plugins find a process, two threads, a private RWX VAD, modules, and completion
handles. WATER connects the same callback to four independently
recovered Critical Work/Timer/Wait/I/O objects and retains the provenance of
each relationship.

## Claims that are supported

The following wording is suitable for the README, white paper, and contest
submission:

> WATER is a read-only Volatility 3 extension for
> reconstructing supported Windows x64 user-mode Thread Pool Work, Timer, Wait,
> and I/O objects from memory images. Within the reviewed Volatility core,
> community, 2024/2025 contest, and PoolParty source set, no equivalent offline
> reconstruction workflow was identified. The project contributes multi-root
> provenance, callback-memory correlation, integrity and graph views, bounded
> callback-flow analysis, and fail-closed exact-identity selection.

This wording describes the reviewed scope and the implemented contribution. It
does not turn an absence search into a universal priority claim.

## Claims that are not supported

Do not claim any of the following:

- "the first in the world", "the first ever", or "the only tool";
- discovery of PoolParty or of Windows Thread Pool injection;
- detection of every PoolParty variant or every Thread Pool attack;
- support for every Windows version, every update, x86, or ARM64;
- proof that a callback executed, when it was created, or who created it;
- a malware verdict from a risk score;
- a population-wide false-positive rate from the retained benign controls.

## Residual uncertainty

This review is deliberately bounded. Private products, unpublished research,
unindexed repositories, later publications, and tools described in languages
not used by the searches may overlap. Before final submission, repeat the
public search, record the new date, and amend this document if a closer tool is
found. A newly discovered adjacent implementation would narrow the novelty
claim; it would not erase the independently tested engineering contribution.

