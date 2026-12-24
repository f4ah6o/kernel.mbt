# Virtual Network (`machine/network.mbt`)

## Sparse O(N) Switch

`VirtualNetwork` models a deterministic L3/L4 packet switch over `VirtualClock` with O(1) endpoint lookup and no O(N²) adjacency matrices:

- **Endpoints (`attach` / `detach`)**: Assigns deterministic `10.x.y.z` IPv4 addresses and optional `MachineId` bindings so packet arrival can wake sleeping/blocked machines in a `MachinePool`.
- **Fault Injection**:
  - Configurable `default_latency_ns` and per-packet `latency_override_ns`.
  - Deterministic packet drop rate (`drop_ppm`, parts-per-million) driven by `DeterministicRng`.
  - Directional/symmetric link partitions (`partition(a, b)`, `heal(a, b)`, `heal_all()`) and full node isolation (`set_isolated(node, true)`).

## Measured Throughput

Measured with `bench_cli network 10000 100000` (10,000 attached nodes, 100,000 packets sent & delivered across `advance_time(2 ms)`):

- **Total wall time**: **13.55 ms** (~7.38M packets/sec including endpoint setup & delivery)
- **Delivery**: **100,000 / 100,000 delivered, 0 dropped**
