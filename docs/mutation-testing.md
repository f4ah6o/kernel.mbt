# Mutation Testing (`gpui-mbt/turtles`)

Executed with **`turtles 0.5.1`** (`moon 0.1.20261207`, target `native`) on `/tmp/kernel_mbt`.

## Summary (`proc/epoll.mbt`)

| Metric | Value |
| --- | --- |
| Total module mutants (`--list`) | 2,918 |
| Selected (`proc/epoll.mbt`) | 73 |
| Killed | 42 |
| Survived | 31 |
| Timeout / Unviable | 0 / 0 |
| Mutation Score | **57.53%** |
| Assertion kills | 92 |
| Baseline duration | 4,122 ms (check 246 ms, test 3,790 ms) |

## Notable Surviving Clusters

- `poll_cursor` adjustment branches in `remove()` and `prune_closed()`
- `modify()` generation-counter decrement / re-arming edge cases
- Redundant `ofd.refs > 0` guards in `add()` and `modify()` when already pruned
