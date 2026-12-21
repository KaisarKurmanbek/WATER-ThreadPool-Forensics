# WATER 1.0 Output Reference

This reference describes the stable JSON fields emitted by the four public
analysis commands, the compact `Summary`, and the read-only `ProfileInfo`
diagnostic. Run Volatility
with `-r json` to preserve field names and values.

The machine-readable Draft 2020-12 contract is
[packaged JSON schema](../../release/threadpool_inspector_v09/schemas/public-output-v1.schema.json).
It freezes exact field names, field order, JSON types, bounded enums, and the
Volatility `__children` renderer field for release `1.0`.

## Conventions

- Addresses are rendered as integers in JSON and as hexadecimal values in the
  default Volatility table renderer.
- Interpret unavailable markers according to the field. An empty value,
  `<unavailable>` or `Unknown` may mean the property was not established.
  Zero can also be a valid value (for example, a score or null context);
  do not apply one absence rule to every field.
- `Yes` and `No` report an observed property; `Unknown` reports insufficient
  evidence.
- `RiskScore` and `RiskLevel` prioritize review. They are not a malware verdict.
- Every row may contain Volatility's renderer field `__children`; it is not a
  WATER evidence field.

Risk thresholds are deterministic:

| Score | Level |
|---:|---|
| 0 | Info |
| 1–29 | Low |
| 30–59 | Medium |
| 60–84 | High |
| 85–100 | Critical |

## `threadpool.ProfileInfo`

The command emits exactly one selector-diagnostic row and performs no Thread
Pool object parsing.

| Field | Meaning |
|---|---|
| `Status` | `Supported` when one exact registered identity was selected; otherwise `Unsupported`. |
| `Reason` | Machine-readable reason returned by the exact selector. |
| `Explanation` | Plain-language explanation of the selector decision. |
| `RecommendedAction` | Fail-closed next action, or the safe command to run after a supported result. |
| `KernelBuild` | Kernel build observed by the Volatility Windows layer. |
| `ProductType` | Observed Windows client/server product scope. |
| `ProfileID` | Exact registered profile identifier, or `<none>`. |
| `ProcessSource` | `active` or `scanned`, identifying the process evidence used. |
| `NtdllMachine` | PE machine value of the selected native `ntdll.dll`. |
| `NtdllPETimestamp` | PE timestamp of the selected native `ntdll.dll`. |
| `NtdllSizeOfImage` | PE `SizeOfImage` of the selected native `ntdll.dll`. |
| `NtdllPdbGuid` | RSDS GUID, when present in RAM. |
| `NtdllPdbAge` | RSDS age, when present. |
| `NtdllPdbName` | RSDS PDB name, when present. |
| `RegisteredProfiles` | Number of exact identities compiled into this release. |
| `SafetyBoundary` | Explicit confirmation that object parsing was not performed. |

## `threadpool.Summary`

The command emits exactly one aggregation row from the same exact object
stream used by `threadpool.Objects`. It prioritizes review but does not issue a
malware verdict.

| Field | Meaning |
|---|---|
| `Status` | `PriorityCritical`, `PriorityHigh`, `ObjectsObserved`, or `NoRowsAtRiskFloor`. |
| `RiskFloor` | Configured minimum risk level; counts include only rows at or above this floor. |
| `LowConfidenceIncluded` | Whether low-confidence candidates were included in the summarized object stream. |
| `ProcessesAnalyzed` | Number of processes supplied to the exact object parser after PID filtering. |
| `ProcessesWithObjects` | Number of distinct PIDs represented by recovered objects. |
| `Objects` | Total recovered object rows. |
| `Work` | Recovered Work objects. |
| `Timer` | Recovered Timer objects. |
| `Wait` | Recovered Wait objects. |
| `Io` | Recovered IO objects. |
| `Unknown` | Objects conservatively placed in the unknown type bucket. |
| `Critical` | Critical-risk object rows. |
| `High` | High-risk object rows. |
| `Medium` | Medium-risk object rows. |
| `Low` | Low-risk object rows. |
| `Info` | Informational object rows. |
| `Unscored` | Rows intentionally not assigned a numeric risk classification. |
| `MaxRiskScore` | Highest deterministic score in the summarized rows. |
| `HighestRiskPIDs` | Sorted comma-separated PIDs tied at the maximum nonzero score. |
| `TopRiskReasons` | Up to five reasons formatted as deterministic `reason=count` pairs. |
| `RecommendedAction` | Safe next detailed views based on the observed priority. |
| `SafetyBoundary` | Explicit reminder that aggregation is not a malware verdict. |

`NoRowsAtRiskFloor` means that no rows met the active filters. It does not
prove that the system had no Thread Pool objects; rerun with `--min-risk info`
and consider acquisition quality, PID filters and identity selection.

## `threadpool.Objects`

One row describes one recovered Thread Pool object candidate and its observed
callback, ownership, and completion relationships.

### Identity and discovery

| Field | Meaning |
|---|---|
| `PID` | Process identifier containing the recovered object. |
| `Process` | Process image name. |
| `Build` | Windows kernel build selected for the analysis. |
| `Object` | Address of the recovered Thread Pool object. |
| `ObjectType` | Recovered type, normally `Work`, `Timer`, `Wait`, or `Io`. |
| `Provenance` | Comma-separated recovery roots that independently reached the object. |
| `Confidence` | Structural confidence assigned to the candidate. |
| `TypeSource` | Evidence used to classify the object type. |
| `VFuncs` | Address of the object's function-table identity. |
| `VFuncsRVA` | Function-table address relative to the owning `ntdll.dll`. |

### Pool ownership

| Field | Meaning |
|---|---|
| `WorkerFactory` | Kernel `WorkerFactory` object associated with the process pool. |
| `Handle` | Process handle that led to the `WorkerFactory` observation. |
| `Pool` | Address of the recovered `TP_POOL`. |
| `ObjectPool` | Pool pointer stored in the recovered object. |

### Callback and context

| Field | Meaning |
|---|---|
| `RawCallback` | Callback value read directly from the object layout. |
| `RawContext` | Context value read directly from the object layout. |
| `CallbackSource` | Structure member or recovery path that supplied the normalized callback. |
| `Callback` | Normalized callback address used for VAD and flow analysis. |
| `CallbackModule` | Loaded module containing the callback, or an unmapped marker. |
| `CallbackProtection` | VAD protection covering the callback. |
| `CallbackPrivate` | Whether the callback lies in private memory. |
| `CallbackFile` | File backing the callback VAD, when observed. |
| `CallbackDirty` | Observed page-dirty state reported by the Volatility process layer; not a disk-byte comparison. |
| `CallbackBytes` | Bounded hexadecimal prefix captured at the callback address. |
| `CallbackPageSHA256` | SHA-256 of the callback page used for correlation. |
| `Context` | Normalized callback context pointer. |
| `ContextProtection` | VAD protection covering the context, when available. |

### Wait and completion-packet relationships

| Field | Meaning |
|---|---|
| `WaitHandle` | Handle observed in a `TP_WAIT` relationship. |
| `WaitPacket` | Wait-completion packet handle or value associated with the object. |
| `CompletionPacketHandle` | Process handle to the recovered completion packet. |
| `CompletionPacketBody` | Kernel body address of that completion packet. |
| `CompletionKeyContext` | Completion key/context recovered from the packet. |
| `CompletionDirectRelation` | Whether the relation is embedded, external, or unavailable. |

### File-completion relationships

| Field | Meaning |
|---|---|
| `IoFileHandle` | File handle stored by the `TP_IO` object. |
| `FileCompletionSourcePID` | PID whose handle table supplied the file relationship. |
| `FileCompletionSourceProcess` | Name of that source process. |
| `FileCompletionSourceHandle` | Source-process handle to the file object. |
| `FileObject` | Kernel file-object address. |
| `FileCompletionContext` | File completion-context address. |
| `FileCompletionPort` | Completion-port address associated with the file. |
| `FileCompletionKey` | Completion key associated with the file relationship. |
| `FileCompletionRelation` | Classification of the recovered file-completion chain. |
| `TargetCompletionPortHandle` | Target process handle to the completion port, when observed. |

### IOCP relationships

| Field | Meaning |
|---|---|
| `IocpPort` | Kernel I/O completion-port address. |
| `IocpPortHandle` | Process handle to that completion port. |
| `IocpPacket` | Recovered completion-packet address. |
| `IocpPacketType` | Numeric packet-type value from memory. |
| `IocpKeyContext` | Packet key/context value. |
| `IocpApcContext` | Packet APC-context value. |
| `IocpIoStatus` | Packet I/O status value. |
| `IocpIoStatusInformation` | Packet I/O status information value. |
| `IocpDirectRelation` | Classification of the packet-to-object relationship. |

### Triage

| Field | Meaning |
|---|---|
| `RiskScore` | Deterministic score from observed memory properties. |
| `RiskLevel` | `Info`, `Low`, `Medium`, `High`, `Critical`, or `Unscored` where no risk classification is assigned. |
| `RiskReasons` | Semicolon-separated recorded reasons; some observations carry zero score increments. |

Interpret suspicious properties as combinations. For example, a private RWX,
dirty, module-unbacked callback recovered only through an alternate root is
stronger evidence than any one property alone.

## `threadpool.Integrity`

One object can produce multiple integrity rows. Findings describe structural
state and do not independently declare an attack.

| Field | Meaning |
|---|---|
| `PID` | Process identifier. |
| `Process` | Process image name. |
| `Object` | Address of the object to which the finding applies. |
| `ObjectType` | Recovered Thread Pool object type. |
| `Provenance` | Recovery roots supporting the object. |
| `FindingID` | Stable machine-readable finding identifier. |
| `IntegrityState` | Observed structural state. |
| `IntegritySeverity` | Finding severity used for integrity review. |
| `Summary` | Human-readable explanation of the finding. |
| `EvidenceFields` | Object fields supporting the finding. |
| `RiskLevel` | Callback/object triage level copied from the object row. |
| `RiskScore` | Callback/object triage score copied from the object row. |

Important finding identifiers include `absent_from_pool_object_list`,
`multi_root_observation`, `owning_pool_mismatch`,
`wait_completion_chain_incomplete`, `file_completion_chain_incomplete`, and
`iocp_chain_incomplete`.

## `threadpool.Graph`

The graph is a deterministic normalized evidence model. Each row is either a
node or an edge; fields irrelevant to that record type are empty.

| Field | Meaning |
|---|---|
| `RecordType` | `Node` or `Edge`. |
| `NodeID` | Stable graph identifier for a node row. |
| `NodeKind` | Node category such as process, pool, object, callback, or completion resource. |
| `NodeLabel` | Human-readable node label. |
| `Source` | Source node ID for an edge row. |
| `Relation` | Directed relationship name for an edge row. |
| `Target` | Target node ID for an edge row. |
| `Confidence` | Confidence assigned to the edge. |
| `EvidenceFields` | Source object fields that justify the edge. |
| `AttributesJSON` | Deterministically serialized attributes for the node or edge. |

The graph represents relationships visible in the RAM snapshot. It does not
prove historical creator attribution, object creation time, callback intent,
or which worker thread would execute the callback.

## `threadpool.CallbackFlow`

This view decodes only a bounded callback prefix and follows at most two
unambiguous entry transfers. Captured bytes are never executed.

### Source callback

| Field | Meaning |
|---|---|
| `PID` | Process identifier. |
| `Process` | Process image name. |
| `Object` | Address of the source Thread Pool object. |
| `ObjectType` | Recovered object type. |
| `Callback` | Source callback address. |
| `CallbackModule` | Module containing the callback, when mapped. |
| `CallbackProtection` | Callback VAD protection. |
| `CallbackPrivate` | Whether the callback lies in private memory. |
| `CallbackDirty` | Observed page-dirty state; Unknown when unavailable. No disk-byte comparison is implied. |
| `CapturedBytes` | Number of bytes safely captured from the callback. |
| `CallbackBytesSHA256` | SHA-256 of the captured callback prefix. |

### Bounded decoding

| Field | Meaning |
|---|---|
| `FlowStatus` | Decoder outcome such as decoded, unavailable, or truncated. |
| `Decoder` | Decoder used, normally Capstone or the conservative fallback. |
| `AnalyzedBytes` | Number of captured bytes consumed by decoding. |
| `InstructionSummary` | Bounded textual instruction summary at the callback. |
| `TransferTargets` | Direct targets recovered from decoded instructions. |
| `FlowSignals` | Triage signals such as an entry trampoline. |
| `Truncated` | Whether analysis stopped at its safety boundary. |
| `FollowedHops` | Number of unambiguous entry transfers followed, from zero to two. |

### First transfer target

| Field | Meaning |
|---|---|
| `FirstTransfer` | Instruction form that supplied the first target. |
| `FirstTarget` | First direct entry-transfer target. |
| `FirstTargetModule` | Module containing the first target. |
| `FirstTargetVadProtection` | VAD protection at the first target. |
| `FirstTargetPrivate` | Whether the first target lies in private memory. |
| `FirstTargetFile` | File backing the first target VAD. |
| `FirstTargetLeafPte` | Observed leaf page-table entry. |
| `FirstTargetLeafPteNx` | Whether the leaf PTE has the NX bit set. |
| `FirstTargetLeafPteExecutable` | Executability derived from the leaf PTE. |
| `FirstTargetFlowStatus` | Bounded decoder status at the first target. |
| `FirstTargetInstructions` | Bounded instruction summary at the first target. |

### Second transfer target

| Field | Meaning |
|---|---|
| `SecondTransfer` | Instruction form that supplied the second target. |
| `SecondTarget` | Second direct entry-transfer target. |
| `SecondTargetModule` | Module containing the second target. |
| `SecondTargetVadProtection` | VAD protection at the second target. |
| `SecondTargetPrivate` | Whether the second target lies in private memory. |
| `SecondTargetFile` | File backing the second target VAD. |
| `SecondTargetLeafPte` | Observed leaf page-table entry. |
| `SecondTargetLeafPteNx` | Whether the second target leaf PTE has NX set. |
| `SecondTargetLeafPteExecutable` | Executability derived from that leaf PTE. |

### Copied triage fields

| Field | Meaning |
|---|---|
| `RiskLevel` | Triage level of the source object and callback. |
| `RiskScore` | Triage score of the source object and callback. |

`CallbackFlow` is rapid forensic triage, not a replacement for complete
reverse engineering in Ghidra or IDA.

## Stable consumer contract

Automations should key on field names and `FindingID`, not human-readable
summaries. Preserve the raw JSON, exact command, memory-image SHA-256,
Volatility version, plugin version, selected PID, and any graph export in the
case record.
