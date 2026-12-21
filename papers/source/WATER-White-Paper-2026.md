# WATER

## Provenance-Aware Reconstruction of Windows User-Mode Thread-Pool Topologies from Volatile Memory

Windows Asynchronous Thread-Pool Evidence Reconstruction

Kurmanbek Kaisar Asyluly | Volatility Plugin Contest 2026

Documentation revision: 20 December 2026

## Abstract

An executable page is a lead. A recovered scheduling object that references it adds context an examiner can inspect. WATER reconstructs that context for Windows user-mode thread pools: which Work, Timer, Wait and I/O objects reference a callback, how those objects were recovered, and what the captured memory supports.

WATER is a read-only Volatility 3 extension combining bounded object recovery, explicit provenance, callback-memory correlation and six coordinated analytical views. In the recorded comparison, standard commands exposed a process, threads, private executable memory and completion handles. WATER additionally recovered four scheduling classes referencing the same callback, with their recovery paths. This is the project's central contribution: making the scheduling relationships around callback memory available as reproducible forensic evidence.

The release registers nine exact Windows x64 identities. A separate adaptive workflow supports candidate derivation and validation; unknown identities are rejected by ordinary analysis. A public controlled sample reproduces 12 objects, four Critical object rows sharing one callback, and eight frozen outputs. Historical evaluation covers 12 retained RAM scopes; the December package has recorded fresh installation and demo checks. These results establish recovery and reproducibility within the tested scope, without implying proof of execution or a population-wide detection rate.

## Keywords

Memory forensics, Volatility 3, Windows thread pools, process injection, PoolParty, adaptive profile derivation, callback analysis, TP_WORK, TP_TIMER, TP_WAIT, TP_IO, evidence graph

## Contribution at a Glance

| Analytical need | WATER contribution | Reviewable evidence |
|---|---|---|
| Understand the role of an executable region | Recovered scheduling objects and callback references | Comparative case in Section 8 |
| Assess why an object was accepted | Recovery paths and supporting structure fields | Recovery method in Section 4 |
| Separate structural and memory concerns | Integrity observations alongside callback properties and risk reasons | Public commands in Section 6 |
| Reproduce a finding | Controlled RAM sample and eight frozen outputs | Demonstration in Section 7 |
| Interpret support correctly | Exact identity selection and a separate adaptive research route | Identity and adaptation in Section 5 |

The examiner gains concrete addresses, object types and relationships to correlate with process, thread, module, handle and disk evidence. Distinct recovery paths can reinforce a structural observation where they survive; they are not statistically independent measurements. Analyst time savings have not been measured.

## 1 Investigation Problem

Process injection hides attacker-controlled execution inside another process. MITRE ATT&CK groups this behavior under Process Injection T1055 and notes that execution can be masked by a legitimate process [5]. SafeBreach demonstrated eight PoolParty techniques that abuse Windows thread pool internals, including task queues, I/O completion, wait objects, direct completion packets, and timer queues [3][4]. These techniques established the offensive relevance of the artifact family. They did not provide a post-mortem method for reconstructing the corresponding user-mode objects from an offline RAM image.

A conventional memory-forensic workflow can find important pieces of the incident. Process plugins identify the target process. Thread enumeration establishes its threads. VAD and malfind-style analysis identifies a private writable and executable page. Module listing shows that the page is not backed by a loaded DLL. Handle analysis exposes WorkerFactory, completion-port, timer, file, and wait-completion resources. In the recorded comparison, these outputs did not directly answer which thread pool object references the page, how that object was recovered, which completion resource is related to it, or whether several scheduling mechanisms converge on the same callback.

The missing relationship matters because an executable private page is not self-explanatory. It may be legitimate generated code, a diagnostic artifact, an unpacked component, or injected code. A callback pointer inside a structurally valid TP_WORK, TP_TIMER, TP_WAIT, or TP_IO object supplies a different kind of evidence: it connects memory placement to an execution mechanism. The investigator can then prioritize the process, preserve the supporting structure, compare independent recovery roots, and decide what evidence to acquire next.

[[FIGURE:architecture.png|Figure 1  From a RAM image to a bounded thread pool finding]]

## 2 Windows Thread Pool Objects

Microsoft documents the current thread pool as an object-based API. A process may use a default pool or create additional pools. A work object posts a callback for a worker thread. A timer object posts a callback when its timer expires. A wait object posts a callback when a handle becomes signaled or a timeout expires. An I/O object associates a file handle with the pool's I/O completion port and calls its callback after asynchronous I/O completes [1][2].

The public API describes behavior, but a memory image contains implementation-specific user-mode structures and related kernel objects. The relevant private layouts change across Windows builds. The analyzer therefore cannot safely assume that every system marketed as Windows 11, or even every system with the same build family, uses an identical private layout.

For forensic purposes, the four primary object types can be understood as follows.

| Object | Normal trigger | Forensic question |
|---|---|---|
| Work | Explicit submission | Which callback is referenced by a recovered work object |
| Timer | Timer expiration | Which callback may run after a delay or on a schedule |
| Wait | Signaled handle or timeout | Which callback is connected to an event and wait completion path |
| IO | Completed asynchronous I/O | Which callback is connected to a file and completion port relationship |

These objects can survive in process memory long enough to be captured even when their callbacks are not executing. A RAM image can therefore preserve a scheduling relationship that does not appear as a distinct thread start address at acquisition time. The snapshot does not establish when the object was created, which actor created it, or whether its callback executed. The plugin treats the relationship as snapshot evidence and preserves unknown values as unknown.

## 3 Threat Model and Forensic Scope

The plugin addresses offline analysis of Windows x64 user-mode thread pool objects. Its primary suspicious pattern is a structurally plausible scheduling object whose callback points to memory with one or more of these properties:

- writable and executable protection;
- private executable allocation;
- executable memory without file backing;
- a dirty executable page;
- an address outside every loaded module;
- recovery through an alternate root despite absence from the ordinary pool list;
- an incomplete or inconsistent completion relationship.

No single property proves malicious activity. The deterministic score prioritizes combinations for analyst review. A Critical result means that the row crossed the release's review threshold; it does not mean that malware was proved. The graph also represents relationships visible in one snapshot, not a historical timeline.

The implementation does not attach to a live endpoint, modify the captured host, trigger a timer, signal a wait, submit work, queue an I/O completion, or execute a recovered callback. It reads through Volatility translation layers and emits renderer rows. This boundary distinguishes the project from live offensive PoolParty implementations.

[[FIGURE:threat_model.png|Figure 2  Four scheduling objects converging on one private executable callback]]

## 4 Recovery Method

### 4.1 Multiple recovery roots

Relying on one list would make the result fragile. A damaged image may omit a link, an object may be deliberately unlinked, or one relevant page may have been paged out. The analyzer uses several bounded roots and records the root that reached each candidate.

| Recovery root | Principal evidence |
|---|---|
| Pool object lists | Work, Timer, Wait, and I/O objects associated with a recovered TP_POOL |
| Timer heaps and queues | Timer objects linked through timer scheduling structures |
| Wait completion packets | Wait objects related to kernel wait-completion resources |
| File completion context | I/O objects connected to file completion metadata |
| I/O completion evidence | Completion ports, packets, keys, and related process handles |

Candidates reached through more than one supported path retain all observed provenance. Duplicate addresses are normalized into one object row. Every linked traversal tracks visited addresses and has a fixed ceiling. Invalid pointers, cycles, unreadable memory, and exhausted bounds stop the affected walk rather than expanding it indefinitely.

### 4.2 Structural validation

The analyzer validates pool ownership, object type evidence, callback and context pointers, completion relationships, VAD placement, module ownership, page protection, and available dirty-page evidence. It does not repair a structure to make it fit. Missing evidence reduces confidence or produces an explicit integrity finding.

Important integrity findings include absence from the pool object list, multiple independent observations, owning-pool mismatch, incomplete wait completion chains, incomplete file completion chains, and incomplete I/O completion paths. The Integrity view separates these structural statements from the callback risk classification.

### 4.3 Callback correlation

For each normalized callback, the plugin records the containing VAD, protection, private status, file backing, loaded-module ownership, observed dirty state, a bounded byte prefix, and a page hash when available. These fields let an analyst group objects that share a callback and compare the callback with other memory-forensic evidence. `CallbackDirty` is the observed page-dirty result returned by the Volatility process layer. It is not a byte comparison against an original disk file. VAD protection describes a memory-region property; it is not a substitute for the leaf-PTE observations reported separately by CallbackFlow.

CallbackFlow captures at most 96 bytes on the public path and retries with 16 bytes if the larger read crosses unavailable memory. It decodes no more than 16 instructions, follows only an unambiguous entry transfer, records at most two hops, and never treats a call or ambiguous pointer slot as a proven target. Capstone is used when installed; a conservative fallback recognizes a small set of x64 entry forms. Neither decoder executes instructions.

### 4.4 Evidence graph

The Graph command converts recovered rows into deterministic nodes and directed edges. Node kinds include processes, pools, thread pool objects, callbacks, modules, VADs, and completion resources. Each edge names the source fields that justify the relationship. Graphs can be rendered as Volatility rows or exported as JSON, GraphML, and Mermaid.

The graph supports pivoting and communication. It does not prove creator attribution, callback intent, creation time, or the specific worker thread that would have executed the callback.

## 5 Exact Identity Selection

Private thread pool layouts cannot be selected safely by a marketing name or build number alone. WATER examines the kernel build and product scope together with the native ntdll PE identity and RSDS record. Registered profiles can also bind the paired KERNEL32 and KernelBase dispatcher identities. The PE debug directory and CodeView information provide the PDB identity used by this boundary [11].

The public ProfileInfo command performs this selection without parsing thread pool objects. It emits one row containing the decision, observed identity, selected profile, explanation, recommended action, and an explicit safety boundary. Object commands may run only after one exact registered identity is selected.

[[FIGURE:identity_flow.png|Figure 3  Exact identity selection and fail closed behavior]]

### 5.1 Adaptive is a separate evidence workflow

Adaptive support is a first-class part of WATER, but it is intentionally separated from ordinary case analysis. This is the central safety idea:

```text
ordinary forensic plane:
registered exact identity -> parse -> six public views
unknown identity          -> Unsupported -> stop before object parsing

adaptive research plane:
Unsupported identity
    -> preserve exact evidence
    -> derive a research candidate
    -> require independent RAM consensus
    -> bind the result to one capture
    -> validate positive, benign and rejection controls
    -> register one proven exact identity
    -> ordinary forensic plane may now accept that identity
```

There is no arrow from an unknown identity directly to ordinary object parsing. Adaptability is achieved by safely learning and registering a new exact layout, not by guessing offsets from a nearby Windows build.

[[FIGURE:adaptive_flow.png|Figure 4  Two-plane adaptive derivation and registration workflow]]

WATER distinguishes three authority levels.

| Authority level | What has been proved | Can ordinary analysis use it? |
|---|---|---|
| Research candidate | Exact symbols, type information and bounded instruction facts formed a complete layout hypothesis | No |
| Dump-scoped adaptive pass | Independent relationships in one RAM image agree with the candidate, which is bound to that image and its module identities | No; the claim is valid only for that capture |
| Registered exact identity | Independent positive and benign captures, framework parity, rejection tests and the final registration gate passed | Yes, but only for that exact identity |

This distinction keeps a layout hypothesis separate from a validated registration and reduces the risk of unsupported reconstruction. It does not eliminate parser defects or incomplete-memory uncertainty.

### 5.2 How an ordinary analyst uses adaptive support

Every case begins with `ProfileInfo`:

```bash
python3 vol.py -r json \
  -p volatility3_plugins \
  -f memory.raw \
  threadpool.ProfileInfo \
  > profile-info.json
```

If exactly one registered identity is selected, the analyst continues with `Summary`, `Objects`, `Integrity`, `Graph`, and `CallbackFlow`. The selected profile may have an identifier beginning with `adaptive-`; this records how its evidence was originally derived. It does not make runtime selection less strict.

If `ProfileInfo` returns `Unsupported`, the analyst must:

1. stop WATER object analysis;
2. preserve `profile-info.json` and the exact error output;
3. calculate and preserve the RAM-image SHA-256;
4. preserve `windows.info`, acquisition metadata, Volatility version and Python version;
5. preserve native `ntdll.dll`, `KERNEL32.dll`, `KernelBase.dll` and kernel identity evidence when available;
6. request the separate adaptive research workflow if the case justifies development of a new profile.

The analyst must not force a neighboring profile, copy offsets from a similar build, or describe `Unsupported` as evidence that the system is clean. It means only that WATER refused to make an unverified structural claim.

### 5.3 How WATER derives a new profile

The maintainer-facing workflow contains seven controlled stages.

1. **Preserve the capture.** WATER records the exact RAW hash and size, acquisition metadata, module identities, tool versions and unsupported decision. The image remains read-only.
2. **Construct a candidate.** Matching PDB/ISF data and bounded disassembly derive private structure offsets, VFuncs type identities and KERNEL32/KernelBase dispatcher facts. The candidate remains explicitly `research_only_not_loadable`.
3. **Require RAM consensus.** Candidate facts must agree with independent relationships in memory: reciprocal list links, owning-pool consistency, VFuncs relative to the captured `ntdll.dll`, callback and context plausibility, and Timer, Wait, file-completion or IOCP roots. One plausible row is insufficient; contradictions fail closed.
4. **Bind the result to one dump.** A successful adaptive result is authenticated by the RAW SHA-256 and size, candidate hash, module identities and the active Volatility layer stack. Its claim is limited to that captured image.
5. **Check framework parity.** The same input, candidate and options must produce deterministic rows, order, values, exit status and rejections under the supported stable and development Volatility environments.
6. **Validate independent captures.** Promotion requires at least two independent positive captures, a separate exercised benign capture, expected semantic transitions, and negative tests for mixed, duplicate and mismatched identities. Replaying the same RAM twice is not an independent capture.
7. **Register only the proven identity.** A final hash-bound gate adds that identity and profile to the ordinary selector. The claim is not broadened to every edition or update that shares a marketing name or nearby build number.

The release includes the reproducible candidate-preparation entrypoint:

```bash
python3 -m threadpool_inspector_v09.tools.prepare_adaptive_candidate \
  --ntdll identity/ntdll.dll \
  --kernel identity/ntoskrnl.exe \
  --kernelbase identity/KernelBase.dll \
  --kernel32 identity/KERNEL32.dll \
  --build BUILD --product-type PRODUCT_TYPE \
  --pdbconv-python /path/to/python \
  --volatility-root /path/to/volatility3 \
  --output-dir evidence/new-identity-candidate
```

Candidate preparation depends on sufficient exact type and instruction evidence. It cannot guarantee a candidate for every Windows update; where those inputs are unavailable, preparation may stop. The registered no-public-PDB identity is a specific retained case, not a universal substitute for missing symbols.

An offline laboratory may supply all four exact ISFs instead of downloading them. Partial mixtures are rejected. Candidate preparation requires complete symbol and bounded instruction evidence; it does not publish a partial profile.

The capture-bound analysis views require three explicit files:

```text
candidate-profile + ram-consensus + capture-path
```

Before emitting rows, the adaptive runtime reloads the candidate and consensus, rehashes the complete capture, and verifies that the same local file backs the active Volatility layer stack. A successful dump-scoped result still does not change ordinary compatibility.

### 5.4 What the adaptive feature has already achieved

Six of the nine released profile identifiers carry the `adaptive` prefix. The prefix records that the identity passed the adaptive evidence path; it does not enable a permissive fallback. Those profiles are now ordinary exact profiles because they completed registration.

The release evidence therefore demonstrates both sides of the design:

- unknown identities are rejected before private object parsing;
- newly researched identities can be added without weakening that rejection boundary;
- a dump-scoped success remains separate from global compatibility;
- only a final registered exact identity becomes available through the six public commands.

The release contains nine exact x64 identities.

| Product scope | Build or release | Registered profile |
|---|---|---|
| Windows 10 Pro 22H2 | 19045.2965 | adaptive-exact-19045-76c7bbfd-c37fa3467ec4 |
| Windows 10 Pro 22H2 | 19045.6456 | adaptive-exact-19045-180bf1b9-115dd453a072 |
| Windows Server 2022 | Exact retained 20348 identity | server2022-20348-x64-a2f0e94c |
| Windows 11 client | 26100.9711 | adaptive-global-26100-c031d45b-d804386bb6c8 |
| Windows 11 Enterprise LTSC 2024 | Exact retained 26100 identity | win11-ltsc-26100-x64-219d0663 |
| Windows Server 2025 | Exact retained 26100 release identity | server2025-26100-x64-9c2df547 |
| Windows Server 2025 | 26100.33822 no public exact PDB | adaptive-global-no-pdb-26100-bb58288f-9887d80a9d5b |
| Windows 11 Pro | 26200.9974 | adaptive-exact-26200-44294cbd-168c19201f10 |
| Windows 11 Pro | 26300.9974 | adaptive-exact-26300-44294cbd-3ce880a6a46e |

The registration summary describes the cases and views present in the retained evidence. Registration alone does not establish that every recovery root was exercised on every identity. The promotion stages above describe the research acceptance workflow; the per-identity records define the demonstrated scope.

This table is an identity list, not a claim that every update in each Windows family is supported. The release is limited to x64 user mode. It does not claim x86, ARM64, Linux, or kernel-mode thread pools.

## 6 Public Commands

The public facade follows the Volatility 3 plugin model and returns TreeGrid-compatible output [6][7]. The detailed views use the same object extraction path; ProfileInfo performs identity selection without object parsing.

| Command | Analyst purpose |
|---|---|
| ProfileInfo | Validate system identity before object parsing |
| Summary | Obtain one compact triage row and recommended next views |
| Objects | Review normalized objects, callbacks, ownership, completion relationships, and risk reasons |
| Integrity | Review structural findings independently of the callback score |
| Graph | Inspect and export normalized evidence relationships |
| CallbackFlow | Decode a bounded callback prefix and at most two unambiguous entry transfers |

Summary aggregates recovered rows into one output row, but its current wrapper first collects those rows in memory. Compact output does not imply constant-memory execution.

The release freezes 118 analysis fields, 16 ProfileInfo fields, and 22 Summary fields in a machine-readable JSON schema. Addresses render as integers in JSON and hexadecimal values in the default table renderer. Unknown values remain explicit rather than being converted into a negative claim.

Risk levels use deterministic thresholds.

| Score | Level |
|---:|---|
| 0 | Info |
| 1 to 29 | Low |
| 30 to 59 | Medium |
| 60 to 84 | High |
| 85 to 100 | Critical |

## 7 Controlled Case Study

The public demonstration uses a purpose-built Windows 10 Pro 22H2 build 19045.6456 virtual machine. The guest was cold-booted and network-isolated for acquisition. Hibernation was disabled, the page file was cleared at shutdown, and the native ntdll mapping was locked to keep its exact identity resident. The 6,576,668,672-byte RAM image is bound by SHA-256. The disposable account credential present during acquisition was rotated afterward, and the image passed a documented privacy review.

The fixture creates ordinary Work, Timer, Wait, and I/O objects whose callbacks point to a private writable and executable page containing a one-byte RET instruction. The callback is never invoked during acquisition. This produces ground truth without executing a payload.

ProfileInfo selects `adaptive-exact-19045-180bf1b9-115dd453a072`. The detailed commands recover 12 objects for fixture PID 4692. The four Critical rows are four object relationships to one callback, not four independent attacks. Four controlled objects, one of each primary type, point to the same private RWX callback and receive a score of 100. The remaining rows represent ordinary fixture and process thread pool state.

| Result | Observed value |
|---|---:|
| Recovered objects | 12 |
| Critical findings | 4 |
| Critical types | Work, Timer, Wait, I/O |
| Maximum score | 100 |
| Expected outputs verified | 8 of 8 |
| Release checksums verified (December revision) | 173 of 173 |

The current demo runs from a freshly extracted WATER 1.0 archive in a fresh Python 3.12.15 environment with Volatility 3 2.28.2, Capstone 5.0.9, and pefile 2024.8.26. ProfileInfo, Summary, Objects, Integrity, Graph, CallbackFlow, GraphML, and Mermaid output match frozen hashes.

[[FIGURE:case_graph.png|Figure 5  Simplified evidence graph from the public controlled case]]

## 8 Comparison with Standard Volatility Evidence

A separate controlled positive, PID 5012, was analyzed with `pslist`, `psscan`, `threads`, `malfind`, `vadinfo`, `dlllist`, and `handles`. The standard commands established the target process, two threads, one private RWX VAD, four modules, and relevant completion and worker handles. These are necessary surrounding facts.

WATER added the relationship layer. It recovered 12 objects and connected the same private RWX callback to Critical Work, Timer, Wait, and I/O rows. The Work and Timer objects were reached from pool lists, the Wait object retained both pool-list and wait-completion provenance, and the I/O object retained file-completion and pool-list provenance.

| Question | Standard command evidence | WATER contribution |
|---|---|---|
| Does the process exist | pslist and psscan | Preserves PID and process context on every object |
| Is executable private memory present | malfind and vadinfo | Identifies the exact scheduling objects that reference the page |
| Which modules are loaded | dlllist | States whether each callback belongs to a loaded module |
| Which completion resources exist | handles | Relates available resources to user-mode objects and callback evidence |
| What mechanism may schedule the callback | Not directly expressed by the compared outputs | Classifies Work, Timer, Wait, and I/O and retains recovery provenance |

The plugin complements these commands. It does not replace them, and field absence in one compared output does not prove that no other tool can reconstruct the relationship.

## 9 Evaluation

### 9.1 Retained positive and benign matrix

The retained evaluation contains 12 RAM scopes across nine exact registered identities. One engine produced 4,619 object rows. Nine positive scopes contributed 98 rows and 24 controlled Critical findings. Three benign scopes contributed 4,521 rows with no High or Critical findings. Stable and development engines together produced 9,238 object rows with byte-identical output for all 12 scopes.

| Measure | Result |
|---|---:|
| Registered exact identities | 9 |
| Retained RAM scopes | 12 |
| Positive scopes | 9 |
| Benign scopes | 3 |
| Positive rows | 98 |
| Controlled Critical findings | 24 |
| Benign rows | 4,521 |
| Benign High or Critical findings | 0 |
| Stable and develop object rows | 9,238 |
| Byte-parity scopes | 12 of 12 |

The 24 prioritized findings comprise five Work, five Timer, six Wait, and eight I/O observations. The large scanned benign scope still contains 200 Medium, 4,001 Low, and 293 Unscored rows. The matrix therefore does not support a claim of zero lower-priority false positives. The fixtures are controlled evidence, not a representative enterprise population, and the positive scopes are not independent malware samples.

### 9.2 Public output validation

The public schema validator checked 54 retained executions and 10,098 rows across Objects, Integrity, Graph, and CallbackFlow. Stable and development output contained 5,049 rows each. All 54 executions passed. Graph export validation covered 24 source scopes and 72 deterministic exports across JSON, GraphML, and Mermaid, representing 17,504 nodes and 22,598 edges. Referential integrity, GraphML parsing, deterministic Mermaid aliases, and stable/develop parity passed.

ProfileInfo ran 18 times across nine identities and two framework versions. Every execution selected the expected identity without invoking object parsing, and stable/develop output was byte-identical for all nine identities.

### 9.3 Performance observation

A representative controlled positive was measured once per command under Volatility 3 2.28.2 and a tested 2.28.3 development environment. Each command included framework startup, layer construction, exact identity selection, object parsing, view generation, and JSON rendering.

| Command | Stable seconds | Develop seconds | Stable peak MiB | Develop peak MiB |
|---|---:|---:|---:|---:|
| Objects | 39.58 | 49.98 | 208.4 | 274.2 |
| Integrity | 39.98 | 48.82 | 207.8 | 274.0 |
| Graph | 40.12 | 48.63 | 229.7 | 274.5 |
| CallbackFlow | 39.24 | 47.85 | 210.1 | 276.7 |
| Summary | 43.35 | 48.60 | 207.6 | 274.0 |

These are resource estimates for one retained image and host, not statistical benchmarks. Stable and development sequences ran concurrently, so CPU, storage, and cache contention may affect elapsed time.

### 9.4 Release verification

The December 18 packaging revision passed 90 release and symbol-validation tests, 40 core-helper tests and four packaged smoke tests: 134 executions passed. A fresh installation on macOS ARM64 / Python 3.12.15 with the validated Volatility 2.28.2 reproduced 12 objects, four Critical findings and all eight frozen outputs. The ZIP contains 174 regular members and 173 checksum records. Two clean builds produced SHA-256 `d384f2b4f8a7523472c7a61cc564bb02e291c9e4f6bb47c40acd8618a95e0390`.

The revision adds VSL 1.0 and attribution notices, fixes the installation procedure and obtains Microsoft kernel symbols separately. The full canonical ISF content is verified, excluding only converter producer metadata. All 123 runtime files, nine extension files and eight expected outputs are byte-identical to the previously reviewed release.

The predecessor passed 129 release checks and a separately conducted correctness review with 18 focused adversarial checks. Its recorded blind reviewer installed a fresh Python 3.12.3 environment, found all six commands, authenticated the sample and reproduced the expected findings in 137 seconds. Those reviews are historical evidence for the unchanged runtime, not a new review of December packaging or evidence of external third-party validation.

The recorded release-safety review verified path and symlink rejection, malformed-input handling, fail-closed identity behavior, callback non-execution, archive closure, and absence of credentials or private laboratory paths. The builder and verifier use filesystem-root-anchored, descriptor-relative reads, bind checksum-verified bytes to the completed ZIP, and fail closed when secure descriptor-relative opens are unavailable. One thousand rejected open operations left the descriptor count unchanged.

## 10 Novelty and Prior Work

Abuse of Windows thread pools is not new. SafeBreach described PoolParty in 2023 [3][4]. Memory-forensic callback and injection plugins are also established. The 2024 Volatility contest included TlsCheck for PE TLS callbacks, and the 2025 contest awarded APCWatch and MalAPC for APC-focused analysis [8][9]. Volatility core commands already recover the surrounding process, memory, module, thread, and handle evidence.

The bounded novelty review examined a fixed Volatility 3 source snapshot, the community3 repository, the SafeBreach PoolParty repository, and the official 2024 and 2025 contest submissions. Within that reviewed set, no equivalent offline workflow was found that reconstructs Windows user-mode Work, Timer, Wait, and I/O objects, preserves multi-root provenance, correlates callback memory, emits integrity and graph views, performs bounded callback-flow analysis, fails closed on exact private-layout identity, and preserves a separate evidence-gated adaptive path from an unknown identity to a registered exact profile.

This is a scoped statement. Private products, unpublished work, later publications, and unindexed repositories may overlap. The project does not claim to be the first or only tool, does not claim to have discovered PoolParty, and does not claim to detect every thread pool attack.

## 11 Safety and Limitations

The release has five important boundaries.

First, support is exact and finite. Only nine registered x64 identities are accepted. Build-number similarity does not authorize parsing.

Second, risk is triage. A Critical row identifies a combination that deserves immediate review. It is not a malware verdict and does not prove execution.

Third, a snapshot may be incomplete. Paging, corruption, acquisition smear, overwritten memory, and unavailable pages can remove an object or part of a relationship. Absence of a finding does not prove absence of an attack.

Fourth, the graph is relational rather than historical. It does not prove who created an object, when it was created, the intended behavior of a callback, or which worker thread would execute it.

Fifth, bounded decoding reduces exposure but does not eliminate parser risk. Capstone processes untrusted captured bytes. The fallback decoder is intentionally narrow. Neither path emulates or executes code.

The public runtime closure contains no subprocess or shell execution, dynamic `eval` or `exec`, Windows FFI, socket client, remote request, or callback-triggering code. Pointer walks use visited-address tracking and fixed ceilings. Bound profile and layout files are package-relative, non-symlinked, and hash-verified before use.

The release-verification tools apply the same conservative boundary to files. They reject traversal, symlinked path components, missing or unexpected members, malformed manifests, concurrent mutation observed during a read, and platforms that cannot provide secure descriptor-relative opens. These controls protect the release process; they do not turn internal member checksums into an external signature. The final technical gate therefore authenticates the complete ZIP by its external SHA-256.

## 12 Analyst Workflow

An analyst should begin with identity validation.

```text
vol -p volatility3_plugins -f memory.raw threadpool.ProfileInfo
```

If the status is Supported, Summary provides a bounded first view.

```text
vol -p volatility3_plugins -f memory.raw threadpool.Summary
```

The analyst then uses Objects for the complete normalized rows, Integrity for structural anomalies, Graph for relationship pivots and export, and CallbackFlow for bounded entry analysis. Findings should be correlated with process, VAD, module, thread, handle, timeline, and disk evidence. An Unsupported result should stop object analysis until a new identity is derived, validated with positive and benign controls, and registered.

## 13 Conclusion

WATER gives an examiner a repeatable way to connect callback memory to recovered Windows thread-pool scheduling objects. The value is visible in the comparative case: surrounding process and memory artifacts become specific Work, Timer, Wait and I/O relationships with recorded recovery provenance. An analyst can inspect those relationships, correlate them with other evidence and communicate a qualified finding.

The engineering contribution combines bounded recovery, exact private-layout selection, callback correlation and complementary views in one Volatility 3 workflow. The public demonstration makes the central result directly reproducible. The retained evaluation documents additional exact identities and controlled cases, while the adaptive research workflow provides an explicit route for investigating further layouts.

A useful forensic result must be both informative and open to scrutiny. WATER supplies the object addresses, relationships, memory observations and expected outputs needed for that scrutiny. Its contribution is the additional evidence an examiner can recover and explain from an offline image.

## References

[1] Microsoft. Thread Pool API. https://learn.microsoft.com/en-us/windows/win32/procthread/thread-pool-api

[2] Microsoft. Thread Pools. https://learn.microsoft.com/en-us/windows/win32/procthread/thread-pools

[3] Alon Leviev, SafeBreach Labs. Process Injection Using Windows Thread Pools. https://www.safebreach.com/blog/process-injection-using-windows-thread-pools

[4] SafeBreach Labs. PoolParty source repository, reviewed commit 77e968b35f4bad74add33ea8a2b0b5ed9543276c. https://github.com/SafeBreach-Labs/PoolParty

[5] MITRE ATT&CK. Process Injection T1055. https://attack.mitre.org/techniques/T1055/

[6] Volatility Foundation. Volatility 3 source repository, reviewed commit 77ff0b1932d77527f850c8ced01d85805ea7bf97. https://github.com/volatilityfoundation/volatility3

[7] Volatility 3 Documentation. Writing Plugins, release 2.28.2. https://volatility3.readthedocs.io/en/stable/development.html

[8] Volatility Foundation. 2024 Volatility Plugin Contest Results. https://volatilityfoundation.org/the-2024-volatility-plugin-contest-results-are-in/

[9] Volatility Foundation. 2025 Volatility Plugin Contest Results. https://volatilityfoundation.org/the-2025-volatility-plugin-contest-results-are-in/

[10] Volatility Foundation. 2026 Volatility Plugin Contest Rules. https://volatilityfoundation.org/volatility-plugin-contest/

[11] Microsoft. PE Format and Debug Directory. https://learn.microsoft.com/en-us/windows/win32/debug/pe-format

## Appendix A Evidence Access

This document accompanies the unchanged WATER 1.0.0 source ZIP. The repository's `release/` directory is an exact extraction of that ZIP; the revised papers and guides are separate documentation artifacts.

| Location in the repository | Purpose and availability |
|---|---|
| `verification/README.md` | Current ZIP identity and recorded December release checks |
| `release/demo/expected/` | Frozen public demonstration outputs |
| `release/demo/demo-manifest.json` | Public sample identity and expected hashes |
| `evidence-companion/README.md` | Index separating public reproduction from derived historical summaries |
| `evidence-companion/reports/baseline-comparison.json` | Inspectable summary of the recorded standard-command comparison |
| `evidence-companion/reports/registration-summary.json` | Exact identities and retained case/view results |
| `evidence-companion/reports/performance-observations.json` | Single-run resource observations with scope limits |
| `evidence-companion/reports/installation-review.json` | Historical installation review, with predecessor ZIP identity |
| `docs/analyst/OUTPUT_REFERENCE.md` | Revised field semantics, including CallbackDirty |

The complete historical development evidence corpus and all evaluation RAM images are not bundled. Aggregate figures in Section 9 refer to retained evaluation records, not to new trials in this documentation revision. The public sample supports direct reproduction of the controlled demo. Selected historical reports are available as derived summaries; eight direct predecessor authority records have been located by digest, which does not constitute a completed transitive audit or external validation.

## Appendix B Contest Criteria

The 2026 contest evaluates creativity, usefulness, effort, completeness, submission date, and clarity of documentation [10]. The technical submission addresses those criteria as follows.

| Criterion | Evidence in this submission |
|---|---|
| Creativity | Offline reconstruction of user-mode thread pool scheduling objects and their callback relationships |
| Usefulness | Connects recovered scheduling objects to callback memory and identifies supporting recovery evidence |
| Effort | Private-layout research, nine exact identities, multi-root recovery, six commands, schema and graph exports |
| Completeness | Clean release archive, tests, positive and benign controls, public RAM demonstration, output reference |
| Clarity | Fail-closed ProfileInfo, one-row Summary, field reference, diagrams, explicit limits, reproducible case study |
| Submission date | The package is designed for completion and review before the final deadline |
