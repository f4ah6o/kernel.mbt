const termOut = document.getElementById("term-out");
const termForm = document.getElementById("term-form");
const termIn = document.getElementById("term-in");
const pillWorker = document.getElementById("pill-worker");
const pillSab = document.getElementById("pill-sab");
const bridgeOut = document.getElementById("bridge-out");
const benchOut = document.getElementById("bench-out");
const btnBench = document.getElementById("btn-bench");
const btnBridge = document.getElementById("btn-bridge");
const btnReboot = document.getElementById("btn-reboot");
const mountForm = document.getElementById("mount-form");
const mountPath = document.getElementById("mount-path");
const mountBody = document.getElementById("mount-body");
const tmpFiles = document.getElementById("tmp-files");

const worker = new Worker("./worker.js", { type: "module" });

function appendTerm(text) {
  termOut.textContent += text.replace(/\r\n/g, "\n");
  termOut.scrollTop = termOut.scrollHeight;
}

function updateFiles(listText) {
  tmpFiles.textContent = listText && listText.trim() ? listText : "(empty)";
}

function formatLatency(ns) {
  if (ns < 1000) return `${ns.toFixed(1)} ns`;
  if (ns < 1e6) return `${(ns / 1000).toFixed(2)} µs`;
  return `${(ns / 1e6).toFixed(2)} ms`;
}

worker.onmessage = (ev) => {
  const msg = ev.data;
  switch (msg.type) {
    case "booted":
      termOut.textContent = "";
      appendTerm(msg.output);
      pillWorker.textContent = "Worker: ready";
      pillWorker.className = "pill ok";
      if (msg.sab && msg.isolated) {
        pillSab.textContent = "SAB + Atomics: active";
        pillSab.className = "pill ok";
      } else {
        pillSab.textContent = "SAB: fallback mode";
        pillSab.className = "pill warn";
      }
      updateFiles(msg.files);
      break;
    case "output":
      appendTerm(msg.output);
      updateFiles(msg.files);
      break;
    case "mounted":
      updateFiles(msg.files);
      appendTerm(`\n[host mounted ${msg.path} (rc=${msg.rc})]\nmsh$ `);
      break;
    case "bridge_result":
      bridgeOut.textContent =
        `kernel: ${msg.res}\n` +
        `latency: ${msg.dtUs.toFixed(1)} µs\n` +
        `Atomics: ${msg.sabAtomics}`;
      break;
    case "bench_result":
      btnBench.disabled = false;
      benchOut.innerHTML = "";
      for (const r of msg.results) {
        const row = document.createElement("div");
        row.className = "bench-row";
        const extra = r.gbps ? ` (~${r.gbps.toFixed(2)} GB/s)` : "";
        row.innerHTML = `<span>${r.name}</span><span class="bench-val">${formatLatency(r.nsPerOp)}${extra}</span>`;
        benchOut.appendChild(row);
      }
      break;
    case "error":
      appendTerm(`\n[worker error] ${msg.message}\n`);
      btnBench.disabled = false;
      break;
  }
};

function sendCommand(cmd) {
  worker.postMessage({ type: "input", text: cmd + "\n" });
}

termForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const cmd = termIn.value;
  termIn.value = "";
  sendCommand(cmd);
});

for (const btn of document.querySelectorAll(".quick-cmds button[data-cmd]")) {
  btn.addEventListener("click", () => sendCommand(btn.dataset.cmd));
}

btnReboot.addEventListener("click", () => {
  worker.postMessage({ type: "boot", rows: 24, cols: 80 });
});

btnBridge.addEventListener("click", () => {
  worker.postMessage({ type: "bridge" });
});

btnBench.addEventListener("click", () => {
  btnBench.disabled = true;
  benchOut.innerHTML = `<div class="muted">Running benchmarks inside Web Worker...</div>`;
  worker.postMessage({ type: "bench" });
});

mountForm.addEventListener("submit", (e) => {
  e.preventDefault();
  const path = mountPath.value.trim();
  if (!path) return;
  worker.postMessage({ type: "mount", path, content: mountBody.value + "\n" });
});

// Boot kernel on load
worker.postMessage({ type: "boot", rows: 24, cols: 80 });
