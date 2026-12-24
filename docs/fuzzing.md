# Fuzzing & Stateful Property Testing

## Existing Coverage

- `kernel/m6_fuzz_test.mbt` runs deterministic stateful randomized syscall sequences
  across `native`, `js`, and `wasm-gc` in CI.

## `f4ah6o/moon-fuzz@0.1.3` Integration Status: BLOCKED

`moon-fuzz@0.1.3` was not added to `moon.mod` in this environment due to three
verified blockers:
1. Registry index disk exhaustion: `moon add f4ah6o/moon-fuzz@0.1.3` failed with
   `os error 28` (`No space left on device` on `/home/spark/.moon/registry`).
2. Host Node.js runtime version: local environment provides `node v18.20.4`, while
   the `moon-fuzz` CLI requires **Node.js 24+**.
3. Target matrix: `moon-fuzz@0.1.3` supports `wasm-gc`, `wasm`, and `js` (no `native`).
