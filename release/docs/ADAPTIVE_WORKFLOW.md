# WATER 1.0 Adaptive Workflow

The public `threadpool.*` commands are intentionally fail closed. Adaptive
analysis is a separate research workflow for adding support without pretending
that a nearby Windows build has the same private Thread Pool layout.

## When adaptive work begins

Adaptive work begins only after ordinary analysis returns an unsupported or
ambiguous identity **before object parsing**.

```text
registered exact identity
        └── ordinary analysis

unsupported identity
        └── stop ordinary analysis
            └── separate adaptive research
```

The public command never silently falls through to guessed offsets.

## Why a build number is insufficient

Private user-mode structures can change while the marketing version and kernel
build family remain similar. The selector therefore correlates multiple pieces
of evidence, including:

```text
kernel build and product scope
        +
native ntdll.dll PE identity
        +
ntdll.pdb RSDS GUID and age, when available
        +
KERNEL32 / KernelBase identity evidence
```

These values bind a candidate layout to the captured native runtime instead of
assuming that every installation with the same build number is identical.

## Research stages

### 1. Preserve the capture

Record the RAM-image SHA-256, acquisition metadata, Volatility and Python
versions, `windows.info`, native module identity, and the exact unsupported-
identity error. The image remains read-only.

### 2. Construct a candidate profile

Derive candidate offsets and type identities from trustworthy symbols and
bounded structure evidence. A candidate profile is research input, not yet a
supported profile.

### 3. Require RAM consensus

Candidate fields must agree with independent relationships already present in
the image. Examples include:

- object address and owning-pool consistency;
- `VFuncs` identity relative to the captured native `ntdll.dll`;
- callback and context pointer plausibility;
- list-link consistency;
- independent recovery of the same object through supported roots;
- Wait, file-completion, or IOCP chain consistency.

One plausible row is not sufficient. Contradictory evidence fails closed.

### 4. Bind the result to the exact capture

A successful adaptive result is authenticated by the image SHA-256 and exact
identity evidence. Its valid claim is:

> this candidate layout produced a bounded, internally consistent result for
> this captured image.

It does not yet claim support for a Windows release or build family.

### 5. Test both Volatility engines

The same image, candidate, arguments, and sources must produce deterministic
results on the supported stable and develop Volatility environments. Row order,
field order, values, exit status, and expected rejection cases are compared.

### 6. Validate independent captures

Promotion to an exact registered identity requires, at minimum:

- two independent positive captures;
- a separate benign capture;
- expected semantic transitions between benign and positive controls;
- stable/develop parity;
- negative tests for mixed, duplicate, and mismatched identities;
- source, symbol, command, and output hashes;
- a final fail-closed registration gate.

Independent means that a second replay of the same RAM file is not counted as a
second capture.

### 7. Register only the proven identity

After the gate passes, add the exact identity and its evidence-backed profile to
the ordinary selector. Do not broaden the claim to every machine with the same
kernel build unless those identities were separately validated.

## Possible outcomes

| Outcome | Meaning | Ordinary support changes? |
|---|---|---|
| Candidate rejected | Layout or RAM evidence is contradictory | No |
| Dump-scoped pass | One exact capture is internally consistent | No |
| Reproducible research pass | More evidence exists, but promotion gate is incomplete | No |
| Registered identity | Independent positive/benign and negative gates pass | Yes, for that exact identity |

## What analysts should do

An ordinary forensic analyst should preserve the unsupported result and request
a controlled adaptive evaluation. Analysts should not edit profiles, force a
neighboring identity, or report adaptive output as ordinary supported output.

## Safety properties

The workflow remains read-only and never executes recovered callback bytes. All
walkers are bounded, candidate layouts remain explicit, ambiguous selection is
rejected, and absence of sufficient evidence produces no result rather than a
best-effort guess.
