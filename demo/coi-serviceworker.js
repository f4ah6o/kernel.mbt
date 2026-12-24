/* Minimal Cross-Origin Isolation Service Worker for GitHub Pages (enables SharedArrayBuffer + Atomics). */
if (typeof window === "undefined") {
  self.addEventListener("install", () => self.skipWaiting());
  self.addEventListener("activate", (e) => e.waitUntil(self.clients.claim()));
  self.addEventListener("fetch", (e) => {
    if (e.request.cache === "only-if-cached" && e.request.mode !== "same-origin") return;
    e.respondWith(
      fetch(e.request)
        .then((res) => {
          if (res.status === 0) return res;
          const headers = new Headers(res.headers);
          headers.set("Cross-Origin-Embedder-Policy", "require-corp");
          headers.set("Cross-Origin-Opener-Policy", "same-origin");
          return new Response(res.body, {
            status: res.status,
            statusText: res.statusText,
            headers,
          });
        })
        .catch((err) => console.error("[coi-sw]", err))
    );
  });
} else if (!window.crossOriginIsolated && "serviceWorker" in navigator && window.isSecureContext) {
  navigator.serviceWorker
    .register("./coi-serviceworker.js")
    .then((reg) => {
      if (reg.active && !navigator.serviceWorker.controller) {
        window.location.reload();
      }
      reg.addEventListener("updatefound", () => {
        const nw = reg.installing;
        if (!nw) return;
        nw.addEventListener("statechange", () => {
          if (nw.state === "activated" && !window.crossOriginIsolated) {
            window.location.reload();
          }
        });
      });
    })
    .catch(() => {});
}
