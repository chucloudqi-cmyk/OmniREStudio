# Architecture

OmniRE Studio is a native Rust (egui) reverse-engineering workstation organized into four planes:

1. **Host control plane** - static analyzers, Analysis IR, evidence store, policy, knowledge base and a loopback llama.cpp gateway.
2. **Evidence plane** - read-only sample CAS, hashed artifacts, claims, unknowns and trust domains (`HostStatic`, `GuestObserved`, `ModelInferred`).
3. **Guest execution plane** - QEMU 11.2.0 (WHPX or TCG), QMP orchestration and a COM1 JSON guest agent. Normal boot uses `-nic none` and `-snapshot`.
4. **Knowledge plane** - 68 built-in RE seeds plus runtime `verified-behavior` entries.

Terminology: the local AI pipeline has **7 stages and 8 roles**; the legacy reconstruction pipeline is explicitly the **static-dossier** with 8 static stages (not a behavioral reimplementation). WS4 adds the evidence-bound **BehaviorSpecV2** (`schemas/behavior-spec.v2.schema.json`), `clean-room-guard/1` and the differential runner (`--behavior-diff`). Model output is always advisory `ModelInferred`.

