# Public import and portability pre-review

Original review date: 2026-11-19. Final closure update: 2026-11-23.

This internal pre-review checks whether the current public facade can be loaded
cleanly. It was followed by installation and blind operation of the final
clean release archive.

## Clean plugin surface

The public plugin directory contains exactly two regular files:

```text
volatility3_plugins/__init__.py
volatility3_plugins/threadpool.py
```

Research and historical plugin modules remain under the internal
`threadpool_inspector_v09` package. They must not be copied beside the public
facade because Volatility imports every Python plugin in the supplied plugin
directory; one stale research module can otherwise prevent discovery of all
public commands.

An automated test now fails if an additional regular file appears in the
public directory or either public file changes without updating its authority.

## Verified environments

- All 101 Python files in the frozen V19 runtime closure parsed successfully
  under Python 3.9.6 on macOS 26.5.1 arm64.
- The same 101 files parsed successfully under Python 3.12.3 on Linux 6.8
  x86_64.
- A clean two-file plugin staging directory exposed all six public commands on
  Volatility 3 2.28.2 and 2.28.3.
- Every public command completed its own `--help` path on both frameworks:
  12/12 runs passed with empty stderr.

These results establish the currently tested source/import matrix. They do not
claim support for every Python, Volatility, analyst host OS, or Windows memory
identity.

## Final clean-archive result

An independent blind reviewer unpacked `WATER-1.0.0.zip`, created a fresh
Python 3.12.3 environment, installed Volatility 3 2.28.2, Capstone 5.0.9, and
pefile 2024.8.26, discovered all six public commands, and reproduced the
controlled RAM case in 137 seconds. The run returned 12 objects, four
Critical-priority findings, and all eight frozen outputs. This closes the
clean-installation stage while preserving the finite compatibility boundary
above.
