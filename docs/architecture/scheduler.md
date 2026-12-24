# Cooperative Scheduler (`machine/pool.mbt`)

## Design Goals

- **O(1) Ready Dispatch**: Running a scheduling round touches only runnable machines, never scanning blocked or sleeping machines.
- **0% Idle CPU**: Polling `MachinePool::run_round()` when all `N` machines are blocked performs O(1) work regardless of `N`.
- **ABA-Safe Handles**: `MachineId { index, gen }` uses a monotonically increasing generation counter per slot so stale handles after `destroy()` + slot reuse safely return `None`.

## Data Structures

- **Slot Arena (`slots : Array[PoolSlot]` + `free_indices : Array[Int32]`)**: Reuses destroyed slots without shifting indices.
- **Circular Ready Queue (`ReadyRing`: `ready_buf`, `ready_head`, `ready_tail`, `ready_len`)**: O(1) enqueue/dequeue with automatic power-of-2 growth and `in_ready` deduplication flag per slot.
- **Binary Min-Heap Timer Wheel (`timers : Array[TimerEntry]`)**: O(log N) `sleep_for()` and O(k log N) `advance_time()` wakeup for `k` expired timers.

## Measured O(1) Idle Scaling

Measured with `bench_cli density <N>` (1,000 consecutive `pool.run_round()` calls with all `N` machines blocked on `read(0)`):

| `N` Blocked Machines | `idle_1000_rounds_ran` | Wall Time (1,000 rounds) | CPU Time (1,000 rounds) | Per Round |
| :--- | :--- | :--- | :--- | :--- |
| 1 | 0 | 2 µs | 2 µs | ~2 ns |
| 1,000 | 0 | 2 µs | 2 µs | ~2 ns |
| 10,000 | 0 | 3 µs | 2 µs | ~2 ns |
| 100,000 | 0 | 3 µs | 2 µs | ~2 ns |
| **1,000,000** | **0** | **6 µs** | **3 µs** | **~3 ns** |
