import * as kernel from "./browser.js";

const BENCH_CASES = [
  { kind: 0, name: "getpid (single syscall)", iters: 50000, unit: "ns/op" },
  { kind: 1, name: "dispatch_batch (64x getpid)", iters: 2000, unit: "ns/batch" },
  { kind: 2, name: "RingPipe 64 KiB write+read", iters: 1000, unit: "us/op", bytes: 65536 },
  { kind: 3, name: "AF_UNIX socketpair 64 KiB", iters: 1000, unit: "us/op", bytes: 65536 },
  { kind: 4, name: "mmap2 + munmap 64 KiB", iters: 1000, unit: "us/op", bytes: 65536 },
  { kind: 5, name: "Worker Bridge 64B slot getpid", iters: 5000, unit: "ns/op" },
];

self.onmessage = (ev) => {
  const msg = ev.data;
  try {
    switch (msg.type) {
      case "boot": {
        const banner = kernel.demo_boot(msg.rows || 24, msg.cols || 80);
        const sab = kernel.demo_sab_supported();
        const files = kernel.demo_list_dir("/tmp");
        self.postMessage({
          type: "booted",
          output: banner,
          sab,
          isolated: self.crossOriginIsolated === true,
          files,
        });
        break;
      }
      case "input": {
        const out = kernel.demo_pty_send(msg.text || "");
        const files = kernel.demo_list_dir("/tmp");
        self.postMessage({ type: "output", output: out, files });
        break;
      }
      case "resize": {
        kernel.demo_pty_resize(msg.rows || 24, msg.cols || 80);
        self.postMessage({ type: "resized", rows: msg.rows, cols: msg.cols });
        break;
      }
      case "mount": {
        const rc = kernel.demo_mount_file(msg.path, msg.content);
        const files = kernel.demo_list_dir("/tmp");
        self.postMessage({ type: "mounted", path: msg.path, rc, files });
        break;
      }
      case "bridge": {
        const t0 = performance.now();
        const res = kernel.demo_bridge_ping();
        const dtUs = (performance.now() - t0) * 1000;
        let sabAtomics = "unavailable";
        if (typeof SharedArrayBuffer !== "undefined" && typeof Atomics !== "undefined") {
          const sab = new SharedArrayBuffer(64);
          const view = new Int32Array(sab);
          Atomics.store(view, 0, 2);
          const woken = Atomics.notify(view, 0, 1);
          sabAtomics = `ok (64B SAB, Atomics.notify=${woken})`;
        }
        self.postMessage({
          type: "bridge_result",
          res,
          dtUs,
          sabAtomics,
        });
        break;
      }
      case "bench": {
        const results = [];
        for (const c of BENCH_CASES) {
          // Warmup
          kernel.demo_bench_op(c.kind, Math.min(50, c.iters));
          const t0 = performance.now();
          const acc = kernel.demo_bench_op(c.kind, c.iters);
          const dtMs = performance.now() - t0;
          const nsPerOp = (dtMs * 1e6) / c.iters;
          const gbps = c.bytes ? (c.bytes / nsPerOp) : null;
          results.push({
            name: c.name,
            iters: c.iters,
            nsPerOp,
            gbps,
            acc,
          });
        }
        self.postMessage({ type: "bench_result", results });
        break;
      }
      default:
        break;
    }
  } catch (err) {
    self.postMessage({ type: "error", message: String(err) });
  }
};
