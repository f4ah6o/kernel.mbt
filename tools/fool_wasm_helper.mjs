#!/usr/bin/env node
// Persistent Node.js Wasm helper for f4ah6o/kernel.mbt <-> f4ah6o/fool-lang batch offload.
// Fail-closed: verifies SHA-256 of the fool-lang-compiled .wasm binary (and optional
// provenance.json) before accepting any batch request. Never falls back to JS/reference.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";

const REQ_MAGIC = 0x46424154;
const RESP_MAGIC = 0x46424155;

function parseArgs(argv) {
  const out = {};
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--wasm" && i + 1 < argv.length) out.wasm = argv[++i];
    else if (a === "--sha256" && i + 1 < argv.length) out.sha256 = argv[++i];
    else if (a === "--provenance" && i + 1 < argv.length) out.provenance = argv[++i];
  }
  return out;
}

const args = parseArgs(process.argv);
if (!args.wasm || !args.sha256) {
  process.stderr.write("FATAL: --wasm and --sha256 are required\n");
  process.exit(2);
}

let wasmBytes;
try {
  wasmBytes = fs.readFileSync(args.wasm);
} catch (err) {
  process.stderr.write(`FATAL: cannot read wasm artifact: ${err.message}\n`);
  process.exit(3);
}

const actualSha = crypto.createHash("sha256").update(wasmBytes).digest("hex").toLowerCase();
const expectedSha = args.sha256.trim().toLowerCase();
if (actualSha !== expectedSha) {
  process.stderr.write(
    `FATAL: wasm sha256 mismatch: expected=${expectedSha} actual=${actualSha}\n`
  );
  process.exit(4);
}

if (args.provenance) {
  try {
    const prov = JSON.parse(fs.readFileSync(args.provenance, "utf8"));
    const isHex64 = (v) => typeof v === "string" && /^[0-9a-f]{64}$/i.test(v.trim());
    const provSha = String(prov.wasm_sha256 || "").trim().toLowerCase();
    if (!provSha || provSha !== actualSha) {
      process.stderr.write(
        `FATAL: provenance.json wasm_sha256 mismatch: prov=${provSha} actual=${actualSha}\n`
      );
      process.exit(5);
    }
    for (const k of ["source_sha256", "compiler_stage2_sha256", "wgsl_sha256"]) {
      if (!isHex64(prov[k])) {
        process.stderr.write(`FATAL: provenance.json missing valid ${k}\n`);
        process.exit(5);
      }
    }
    if (!prov.fool_repo_sha || String(prov.fool_repo_sha).trim().length < 7) {
      process.stderr.write("FATAL: provenance.json missing fool_repo_sha\n");
      process.exit(5);
    }
    const wgslSibling = path.join(path.dirname(args.provenance), "xorshift32.wgsl");
    if (fs.existsSync(wgslSibling)) {
      const wgslActual = crypto
        .createHash("sha256")
        .update(fs.readFileSync(wgslSibling))
        .digest("hex")
        .toLowerCase();
      if (wgslActual !== String(prov.wgsl_sha256).trim().toLowerCase()) {
        process.stderr.write("FATAL: sibling xorshift32.wgsl sha256 mismatch\n");
        process.exit(5);
      }
    }
  } catch (err) {
    process.stderr.write(`FATAL: invalid provenance file: ${err.message}\n`);
    process.exit(6);
  }
}

let exportsObj;
try {
  const mod = new WebAssembly.Module(wasmBytes);
  const inst = new WebAssembly.Instance(mod, {});
  exportsObj = inst.exports;
} catch (err) {
  process.stderr.write(`FATAL: WebAssembly instantiation failed: ${err.message}\n`);
  process.exit(7);
}

if (
  typeof exportsObj.step_xorshift32 !== "function" ||
  typeof exportsObj.step_xorshift32_heavy !== "function" ||
  typeof exportsObj.step_mix_alt !== "function"
) {
  process.stderr.write("FATAL: missing required fool-lang Wasm exports\n");
  process.exit(8);
}

// Synchronous fd-level read/write helpers so framing is deterministic and zero-overhead
function readExact(fd, buf) {
  let off = 0;
  while (off < buf.length) {
    let n;
    try {
      n = fs.readSync(fd, buf, off, buf.length - off, null);
    } catch (err) {
      if (err.code === "EAGAIN" || err.code === "EINTR") continue;
      throw err;
    }
    if (n === 0) return false;
    off += n;
  }
  return true;
}

function writeExact(fd, buf) {
  let off = 0;
  while (off < buf.length) {
    let n;
    try {
      n = fs.writeSync(fd, buf, off, buf.length - off);
    } catch (err) {
      if (err.code === "EAGAIN" || err.code === "EINTR") continue;
      throw err;
    }
    if (n === 0) throw new Error("short write");
    off += n;
  }
}

// Signal ready handshake after fail-closed verification & Wasm instantiation
writeExact(1, Buffer.from("FOOL_HELPER_OK\n"));

const hdr = Buffer.allocUnsafe(20);
const respHdr = Buffer.allocUnsafe(20);
let payloadBuf = Buffer.allocUnsafe(4096 * 8);
let outBuf = Buffer.allocUnsafe(4096 * 4);

while (true) {
  if (!readExact(0, hdr)) {
    process.exit(0);
  }
  const magic = hdr.readUInt32LE(0);
  const mode = hdr.readUInt32LE(4);
  const fnId = hdr.readUInt32LE(8);
  const iters = hdr.readUInt32LE(12);
  const count = hdr.readUInt32LE(16);

  if (magic !== REQ_MAGIC) {
    process.stderr.write(`FATAL: bad request magic 0x${magic.toString(16)}\n`);
    process.exit(9);
  }
  if (mode === 0) {
    process.exit(0);
  }
  if (mode === 97) {
    // Deliberate clean EOF (exit 0 without response) for negative control
    process.exit(0);
  }
  if (mode === 98) {
    // Deliberate hang for timeout + bounded termination negative control
    setInterval(() => {}, 10000);
    break;
  }
  if (mode === 99) {
    // Deliberate crash simulation for negative control
    process.exit(42);
  }

  const neededIn = count * 8;
  const neededOut = count * 4;
  if (payloadBuf.length < neededIn) payloadBuf = Buffer.allocUnsafe(neededIn);
  if (outBuf.length < neededOut) outBuf = Buffer.allocUnsafe(neededOut);

  const inSlice = payloadBuf.subarray(0, neededIn);
  if (neededIn > 0 && !readExact(0, inSlice)) {
    process.exit(10);
  }

  const states = new Uint32Array(
    inSlice.buffer,
    inSlice.byteOffset,
    count
  );
  const inputs = new Uint32Array(
    inSlice.buffer,
    inSlice.byteOffset + count * 4,
    count
  );
  const results = new Uint32Array(outBuf.buffer, outBuf.byteOffset, count);

  const t0 = process.hrtime.bigint();
  if (fnId === 1) {
    const f = exportsObj.step_xorshift32;
    for (let i = 0; i < count; i++) {
      results[i] = f(states[i], inputs[i]) >>> 0;
    }
  } else if (fnId === 2) {
    const f = exportsObj.step_xorshift32_heavy;
    for (let i = 0; i < count; i++) {
      results[i] = f(states[i], inputs[i], iters) >>> 0;
    }
  } else if (fnId === 3) {
    const f = exportsObj.step_mix_alt;
    for (let i = 0; i < count; i++) {
      results[i] = f(states[i], inputs[i]) >>> 0;
    }
  } else {
    process.stderr.write(`FATAL: unknown fn_id=${fnId}\n`);
    process.exit(11);
  }
  const computeNs = process.hrtime.bigint() - t0;

  respHdr.writeUInt32LE(RESP_MAGIC, 0);
  respHdr.writeUInt32LE(0, 4);
  respHdr.writeUInt32LE(count, 8);
  respHdr.writeUInt32LE(Number(computeNs & 0xffffffffn), 12);
  respHdr.writeUInt32LE(Number((computeNs >> 32n) & 0xffffffffn), 16);

  writeExact(1, respHdr);
  if (neededOut > 0) {
    writeExact(1, outBuf.subarray(0, neededOut));
  }
}
