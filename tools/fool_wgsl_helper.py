#!/usr/bin/env python3
"""Persistent Playwright Chromium WebGPU WGSL helper for kernel.mbt <-> fool-lang.

Speaks the same binary stdin/stdout framing protocol as tools/fool_wasm_helper.mjs:
  Request:  [magic=0x46424154, mode, fn_id, iters, count] (5 x u32 LE)
            + states[count] (u32 LE) + inputs[count] (u32 LE)
  Response: [magic=0x46424155, status=0, count, compute_ns_lo, compute_ns_hi] (5 x u32 LE)
            + results[count] (u32 LE)

Fail-closed guarantees:
  - Verifies SHA-256 of --wgsl against --sha256 and --provenance (manifest.json)
    including source_sha256, compiler_stage2_sha256, wasm_sha256, wgsl_sha256.
  - Classifies WebGPU adapter into software / hardware / unknown.
  - When --require-hw is passed and adapter != hardware, exits 78 immediately
    with ZERO silent fallback to software or CPU.
  - Never falls back to CPU/Python computation under any circumstance.
"""

from __future__ import annotations

import argparse
import hashlib
import http.server
import json
import re
import struct
import sys
import threading
import time
from pathlib import Path

REQ_MAGIC = 0x46424154
RESP_MAGIC = 0x46424155
HEX64_RE = re.compile(r"^[0-9a-f]{64}$", re.IGNORECASE)


def classify_adapter(info: dict) -> str:
    if info.get("isFallbackAdapter") is True:
        return "software"
    blob = " ".join(
        str(info.get(k, ""))
        for k in ("vendor", "architecture", "device", "description", "adapter_type")
    ).lower()
    if any(tok in blob for tok in ("swiftshader", "llvmpipe", "lavapipe", "software", "warp", "cpu")):
        return "software"
    if any(tok in blob for tok in ("nvidia", "amd", "radeon", "intel", "apple", "adreno", "mali", "vulkan")):
        return "hardware"
    return "unknown"


def read_exact(stream, n: int) -> bytes | None:
    chunks = []
    got = 0
    while got < n:
        part = stream.read(n - got)
        if not part:
            return None
        chunks.append(part)
        got += len(part)
    return b"".join(chunks)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wgsl", required=True)
    ap.add_argument("--sha256", required=True)
    ap.add_argument("--provenance", default="")
    ap.add_argument("--require-hw", action="store_true")
    args = ap.parse_args()

    wgsl_path = Path(args.wgsl)
    try:
        wgsl_bytes = wgsl_path.read_bytes()
    except Exception as exc:
        sys.stderr.write(f"FATAL: cannot read wgsl artifact: {exc}\n")
        return 3

    actual_sha = hashlib.sha256(wgsl_bytes).hexdigest().lower()
    expected_sha = args.sha256.strip().lower()
    if actual_sha != expected_sha:
        sys.stderr.write(
            f"FATAL: wgsl sha256 mismatch: expected={expected_sha} actual={actual_sha}\n"
        )
        return 4

    if args.provenance:
        try:
            prov = json.loads(Path(args.provenance).read_text(encoding="utf-8"))
        except Exception as exc:
            sys.stderr.write(f"FATAL: invalid provenance file: {exc}\n")
            return 6
        if str(prov.get("wgsl_sha256", "")).strip().lower() != actual_sha:
            sys.stderr.write("FATAL: provenance.json wgsl_sha256 mismatch\n")
            return 5
        for key in ("source_sha256", "compiler_stage2_sha256", "wasm_sha256", "wgsl_sha256"):
            if not HEX64_RE.match(str(prov.get(key, "")).strip()):
                sys.stderr.write(f"FATAL: provenance.json missing valid {key}\n")
                return 5
        if len(str(prov.get("fool_repo_sha", "")).strip()) < 7:
            sys.stderr.write("FATAL: provenance.json missing fool_repo_sha\n")
            return 5

    try:
        from playwright.sync_api import sync_playwright  # type: ignore
    except Exception as exc:
        sys.stderr.write(f"FATAL: playwright unavailable: {exc}\n")
        return 77

    wgsl_text = wgsl_bytes.decode("utf-8")

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b"<!doctype html><html><body>fool-wgsl-helper</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    init_js = r"""
async ({ wgsl }) => {
  if (!navigator.gpu) {
    return { ok: false, reason: "navigator.gpu unavailable" };
  }
  const adapter = await navigator.gpu.requestAdapter({ powerPreference: "high-performance" });
  if (!adapter) {
    return { ok: false, reason: "requestAdapter returned null" };
  }
  const rawInfo = adapter.info || {};
  const adapterInfo = {
    vendor: String(rawInfo.vendor || ""),
    architecture: String(rawInfo.architecture || ""),
    device: String(rawInfo.device || ""),
    description: String(rawInfo.description || ""),
    adapter_type: String(rawInfo.type || ""),
    isFallbackAdapter: Boolean(adapter.isFallbackAdapter),
  };
  const device = await adapter.requestDevice();
  const module = device.createShaderModule({ code: wgsl });
  const compInfo = await module.getCompilationInfo();
  const errors = compInfo.messages.filter((m) => m.type === "error").map((m) => m.message);
  if (errors.length > 0) {
    device.destroy();
    return { ok: false, reason: "WGSL compile errors: " + errors.join("; "), adapterInfo };
  }
  const pipeline = device.createComputePipeline({
    layout: "auto",
    compute: { module, entryPoint: "main" },
  });
  const paramsBuf = device.createBuffer({
    size: 16,
    usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST,
  });
  window.__foolGpu = {
    device,
    pipeline,
    paramsBuf,
    cap: 0,
    statesBuf: null,
    inputsBuf: null,
    outputsBuf: null,
    readbackBuf: null,
    bindGroup: null,
  };
  return { ok: true, adapterInfo };
}
"""

    eval_js = r"""
async ({ fnId, iters, states, inputs }) => {
  const g = window.__foolGpu;
  const n = states.length;
  if (n === 0) return { out: [], elapsedNs: 0 };
  if (n > g.cap) {
    if (g.statesBuf) g.statesBuf.destroy();
    if (g.inputsBuf) g.inputsBuf.destroy();
    if (g.outputsBuf) g.outputsBuf.destroy();
    if (g.readbackBuf) g.readbackBuf.destroy();
    const nBytes = n * 4;
    g.statesBuf = g.device.createBuffer({
      size: nBytes,
      usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
    });
    g.inputsBuf = g.device.createBuffer({
      size: nBytes,
      usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
    });
    g.outputsBuf = g.device.createBuffer({
      size: nBytes,
      usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC,
    });
    g.readbackBuf = g.device.createBuffer({
      size: nBytes,
      usage: GPUBufferUsage.COPY_DST | GPUBufferUsage.MAP_READ,
    });
    g.bindGroup = g.device.createBindGroup({
      layout: g.pipeline.getBindGroupLayout(0),
      entries: [
        { binding: 0, resource: { buffer: g.statesBuf } },
        { binding: 1, resource: { buffer: g.inputsBuf } },
        { binding: 2, resource: { buffer: g.outputsBuf } },
        { binding: 3, resource: { buffer: g.paramsBuf } },
      ],
    });
    g.cap = n;
  }
  const nBytes = n * 4;
  const t0 = performance.now();
  g.device.queue.writeBuffer(g.statesBuf, 0, new Uint32Array(states));
  g.device.queue.writeBuffer(g.inputsBuf, 0, new Uint32Array(inputs));
  g.device.queue.writeBuffer(g.paramsBuf, 0, new Uint32Array([n, fnId, iters, 0]));
  const enc = g.device.createCommandEncoder();
  const pass = enc.beginComputePass();
  pass.setPipeline(g.pipeline);
  pass.setBindGroup(0, g.bindGroup);
  pass.dispatchWorkgroups(Math.ceil(n / 64));
  pass.end();
  enc.copyBufferToBuffer(g.outputsBuf, 0, g.readbackBuf, 0, nBytes);
  g.device.queue.submit([enc.finish()]);
  await g.readbackBuf.mapAsync(GPUMapMode.READ, 0, nBytes);
  const out = Array.from(new Uint32Array(g.readbackBuf.getMappedRange(0, nBytes).slice(0)));
  g.readbackBuf.unmap();
  const elapsedNs = Math.max(0, Math.round((performance.now() - t0) * 1e6));
  return { out, elapsedNs };
}
"""

    stdin_buf = sys.stdin.buffer
    stdout_buf = sys.stdout.buffer

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=["--enable-unsafe-webgpu", "--use-gl=angle", "--use-angle=swiftshader"],
            )
            try:
                page = browser.new_page()
                page.goto(f"http://127.0.0.1:{port}/", wait_until="load")
                init_res = page.evaluate(init_js, {"wgsl": wgsl_text})
                if not init_res.get("ok"):
                    sys.stderr.write(f"FATAL: WebGPU init failed: {init_res.get('reason')}\n")
                    return 77
                adapter_class = classify_adapter(init_res.get("adapterInfo", {}))
                if args.require_hw and adapter_class != "hardware":
                    sys.stderr.write(
                        f"FATAL: --require-hw rejected non-hardware adapter ({adapter_class}): "
                        f"{json.dumps(init_res.get('adapterInfo', {}))}\n"
                    )
                    return 78

                stdout_buf.write(f"FOOL_HELPER_OK:{adapter_class}\n".encode("ascii"))
                stdout_buf.flush()

                while True:
                    hdr = read_exact(stdin_buf, 20)
                    if hdr is None:
                        return 0
                    magic, mode, fn_id, iters, count = struct.unpack("<5I", hdr)
                    if magic != REQ_MAGIC:
                        sys.stderr.write(f"FATAL: bad request magic 0x{magic:x}\n")
                        return 9
                    if mode == 0:
                        return 0
                    if mode == 97:
                        return 0
                    if mode == 98:
                        time.sleep(60)
                        return 0
                    if mode == 99:
                        return 42

                    states = []
                    inputs = []
                    if count > 0:
                        raw = read_exact(stdin_buf, count * 8)
                        if raw is None:
                            return 10
                        states = list(struct.unpack_from(f"<{count}I", raw, 0))
                        inputs = list(struct.unpack_from(f"<{count}I", raw, count * 4))

                    res = page.evaluate(
                        eval_js,
                        {"fnId": fn_id, "iters": iters, "states": states, "inputs": inputs},
                    )
                    out = res["out"]
                    elapsed_ns = int(res["elapsedNs"])
                    if len(out) != count:
                        sys.stderr.write(f"FATAL: output length mismatch {len(out)} != {count}\n")
                        return 12
                    rhdr = struct.pack(
                        "<5I",
                        RESP_MAGIC,
                        0,
                        count,
                        elapsed_ns & 0xFFFFFFFF,
                        (elapsed_ns >> 32) & 0xFFFFFFFF,
                    )
                    stdout_buf.write(rhdr)
                    if count > 0:
                        stdout_buf.write(struct.pack(f"<{count}I", *out))
                    stdout_buf.flush()
            finally:
                browser.close()
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
