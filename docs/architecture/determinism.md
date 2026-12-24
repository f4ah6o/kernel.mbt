# Deterministic Simulation (`machine/determinism.mbt`)

## Deterministic Primitives

- **`VirtualClock`**: Explicit `realtime_ns` and `monotonic_ns` counters that advance only via `VirtualClock::advance()` or `MachinePool::advance_time()` — never reading wall-clock host time during deterministic simulation.
- **`DeterministicRng`**: Self-contained xorshift64* PRNG seeded per `Machine` (and overrideable per fork via `rng_seed_override`).
- **`Machine::state_digest()`**: 64-bit FNV-1a digest mixing CPU registers, `pc`, `instret`, `MachineState`, committed guest memory pages, and VFS/FD state. Two runs with identical seeds and event logs produce bit-for-bit identical digests.
- **`EventLog` & `ReplayEvent`**: Records `FeedInput(idx, bytes)`, `AdvanceTime(dt_ns)`, and `StepAll(budget)` and replays them deterministically onto any `MachinePool`.
