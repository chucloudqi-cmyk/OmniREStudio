# Behavior Specification V2 — D:\AI WORK\omni-studio\target\release\behavior-test-app.exe

- Spec: `bspec_67c55e86725526e8` · Kind: `behavior-spec` · Status: **verified**
- Generated: 2026-12-23T08:21:04Z
- Target SHA-256: `a677e10c6110f72b561d030a841006f1058e2ea516dad92310c00b637babba59`
- Evidence records: 21

## States

| State | Description | Evidence |
|---|---|---|
| `uninitialized` Uninitialized | No ledger.txt exists in the work directory; read commands treat the ledger as empty and do not create the file. | 10 |
| `empty` Initialized empty | ledger.txt exists with zero key=value entries (after init or after deleting the last key). | 6 |
| `populated` Populated | ledger.txt exists with one or more key=value entries sorted ascending by key. | 12 |

## Transitions

| From | To | Trigger | Evidence |
|---|---|---|---|
| `empty` | `empty` | `get` | 2 |
| `empty` | `populated` | `add` | 2 |
| `empty` | `populated` | `put` | 2 |
| `populated` | `empty` | `del` | 2 |
| `populated` | `populated` | `add` | 4 |
| `populated` | `populated` | `del` | 4 |
| `populated` | `populated` | `dump` | 10 |
| `populated` | `populated` | `get` | 6 |
| `populated` | `populated` | `put` | 6 |
| `populated` | `populated` | `sum` | 8 |
| `uninitialized` | `empty` | `init` | 4 |
| `uninitialized` | `populated` | `add` | 2 |
| `uninitialized` | `populated` | `put` | 6 |
| `uninitialized` | `uninitialized` | `dump` | 2 |
| `uninitialized` | `uninitialized` | `error` | 6 |
| `uninitialized` | `uninitialized` | `get` | 4 |
| `uninitialized` | `uninitialized` | `sum` | 2 |

## I/O Contract Operations

| Operation | Argv pattern | Exit | Stdout template | File effect | Evidence |
|---|---|---:|---|---|---|
| `init` | `init` | 0 | `OK init` | create-or-truncate ledger.txt to empty | 4 |
| `put` | `put <key> <int>` | 0 | `OK put <key> <value>` | set key=value and rewrite ledger.txt sorted ascending | 10 |
| `add` | `add <key> <int>` | 0 | `OK add <key> <old> <new>` | set key=old+delta (default old=0) and rewrite ledger.txt sorted ascending | 6 |
| `get` | `get <key>` | 0 | `VALUE <key> <value> / MISSING <key>` | read-only | 8 |
| `del` | `del <key>` | 0 | `OK del <key> <removed 0/1>` | remove key and rewrite sorted ledger.txt if removed; otherwise no file mutation | 6 |
| `sum` | `sum` | 0 | `SUM <total>` | read-only | 10 |
| `dump` | `dump` | 0 | `<key>=<value> lines sorted ascending / EMPTY` | read-only | 12 |
| `error` | `<unknown|invalid>` | 2 | `` | none (no ledger mutation on error) | 6 |

## Differential Summary

- Cases: 10 · Passed: 10 · Failed: 0 · Mismatches: 0 · Critical: 0 · Threshold: 1.00 · Verdict: **verified**

## Limitations

- BehaviorSpecV2 is derived exclusively from observed runtime evidence records (process I/O and file snapshots); no decompiled function bodies or original target source are used.
- Differential verification compares only the declared probe case suite; it does not prove behavioral equivalence for arbitrary inputs or hidden OS side channels.
- Clean-room Rust/Python skeletons cover the observed ledger CLI contract; general third-party targets require manually authored behavior specs and probe cases.
- The schema and binding validator support api-sequence/registry-event/window-event/render-event evidence channels, but this benign CLI run only produces process-io, file-event and binary-identity records.
