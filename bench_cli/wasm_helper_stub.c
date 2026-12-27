#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

// Distinct helper error codes:
//   -20 = TIMEOUT
//   -21 = CRASH (non-zero exit or signal)
//   -22 = CLEAN_EOF (child exited 0 unexpectedly)
//   -30 = HARDWARE_GPU_UNAVAILABLE (gpu-webgpu-hw rejected software adapter)
#define FOOL_ERR_TIMEOUT -20
#define FOOL_ERR_CRASH -21
#define FOOL_ERR_EOF -22
#define FOOL_ERR_NO_HW_GPU -30

static pid_t g_helper_pid = -1;
static int g_to_helper_fd = -1;
static int g_from_helper_fd = -1;
static int32_t g_timeout_ms = 30000;
static int32_t g_adapter_class = 0; // 0=wasm, 1=software, 2=hardware, 3=unknown

static int64_t monotonic_ms(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000L);
}

static void sleep_ms(int32_t ms) {
  struct timespec ts;
  ts.tv_sec = ms / 1000;
  ts.tv_nsec = (long)(ms % 1000) * 1000000L;
  nanosleep(&ts, NULL);
}

void fool_helper_set_timeout_ms(int32_t ms) {
  if (ms < 10) ms = 10;
  g_timeout_ms = ms;
}

int32_t fool_helper_adapter_class(void) {
  return g_adapter_class;
}

static int32_t classify_helper_exit(void) {
  if (g_helper_pid <= 0) return FOOL_ERR_EOF;
  int64_t deadline = monotonic_ms() + 250;
  while (1) {
    int st = 0;
    pid_t r = waitpid(g_helper_pid, &st, WNOHANG);
    if (r == g_helper_pid) {
      g_helper_pid = -1;
      if (WIFEXITED(st)) {
        int code = WEXITSTATUS(st);
        if (code == 0) return FOOL_ERR_EOF;
        if (code == 78) return FOOL_ERR_NO_HW_GPU;
        return FOOL_ERR_CRASH;
      }
      return FOOL_ERR_CRASH;
    }
    if (r < 0) {
      g_helper_pid = -1;
      return FOOL_ERR_CRASH;
    }
    if (monotonic_ms() >= deadline) {
      return FOOL_ERR_CRASH;
    }
    sleep_ms(10);
  }
}

static int32_t write_all_fd_timeout(int fd, const void *buf, size_t len, int32_t timeout_ms) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t off = 0;
  int64_t deadline = monotonic_ms() + (int64_t)timeout_ms;
  while (off < len) {
    int64_t rem = deadline - monotonic_ms();
    if (rem <= 0) return FOOL_ERR_TIMEOUT;
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLOUT;
    pfd.revents = 0;
    int pr = poll(&pfd, 1, (int)rem);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return FOOL_ERR_CRASH;
    }
    if (pr == 0) return FOOL_ERR_TIMEOUT;
    if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
      return classify_helper_exit();
    }
    ssize_t n = write(fd, p + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      if (errno == EPIPE) return classify_helper_exit();
      return FOOL_ERR_CRASH;
    }
    if (n == 0) return classify_helper_exit();
    off += (size_t)n;
  }
  return 0;
}

static int32_t read_all_fd_timeout(int fd, void *buf, size_t len, int32_t timeout_ms) {
  uint8_t *p = (uint8_t *)buf;
  size_t off = 0;
  int64_t deadline = monotonic_ms() + (int64_t)timeout_ms;
  while (off < len) {
    int64_t rem = deadline - monotonic_ms();
    if (rem <= 0) return FOOL_ERR_TIMEOUT;
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int pr = poll(&pfd, 1, (int)rem);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return FOOL_ERR_CRASH;
    }
    if (pr == 0) return FOOL_ERR_TIMEOUT;
    ssize_t n = read(fd, p + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return FOOL_ERR_CRASH;
    }
    if (n == 0) return classify_helper_exit();
    off += (size_t)n;
  }
  return 0;
}

static int32_t read_line_timeout(int fd, char *buf, size_t max_len, int32_t timeout_ms) {
  size_t off = 0;
  int64_t deadline = monotonic_ms() + (int64_t)timeout_ms;
  while (off + 1 < max_len) {
    int64_t rem = deadline - monotonic_ms();
    if (rem <= 0) return FOOL_ERR_TIMEOUT;
    struct pollfd pfd;
    pfd.fd = fd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int pr = poll(&pfd, 1, (int)rem);
    if (pr < 0) {
      if (errno == EINTR) continue;
      return FOOL_ERR_CRASH;
    }
    if (pr == 0) return FOOL_ERR_TIMEOUT;
    char ch = 0;
    ssize_t n = read(fd, &ch, 1);
    if (n < 0) {
      if (errno == EINTR) continue;
      return FOOL_ERR_CRASH;
    }
    if (n == 0) return classify_helper_exit();
    buf[off++] = ch;
    if (ch == '\n') {
      buf[off] = '\0';
      return (int32_t)off;
    }
  }
  buf[off] = '\0';
  return -4;
}

static char *dup_bytes_cstr(const uint8_t *data, int32_t len) {
  if (!data || len <= 0) {
    char *s = (char *)malloc(1);
    if (s) s[0] = '\0';
    return s;
  }
  char *s = (char *)malloc((size_t)len + 1);
  if (!s) return NULL;
  memcpy(s, data, (size_t)len);
  s[len] = '\0';
  return s;
}

static int64_t parse_pid_proc_kb(pid_t pid, const char *file, const char *prefix) {
  if (pid <= 0) return -1;
  char path[128];
  snprintf(path, sizeof(path), "/proc/%d/%s", (int)pid, file);
  FILE *f = fopen(path, "r");
  if (!f) return -1;
  char line[256];
  size_t plen = strlen(prefix);
  int64_t val = -1;
  while (fgets(line, sizeof(line), f)) {
    if (strncmp(line, prefix, plen) == 0) {
      long long kb = 0;
      if (sscanf(line + plen, "%lld", &kb) == 1) {
        val = (int64_t)kb;
      }
      break;
    }
  }
  fclose(f);
  return val;
}

void fool_helper_stop(void) {
  if (g_to_helper_fd >= 0) {
    uint32_t hdr[5] = {0x46424154u, 0u, 0u, 0u, 0u};
    (void)write_all_fd_timeout(g_to_helper_fd, hdr, sizeof(hdr), 150);
    close(g_to_helper_fd);
    g_to_helper_fd = -1;
  }
  if (g_from_helper_fd >= 0) {
    close(g_from_helper_fd);
    g_from_helper_fd = -1;
  }
  if (g_helper_pid > 0) {
    int st = 0;
    int reaped = 0;
    // Phase 1: polite wait up to 250ms
    for (int i = 0; i < 25; i++) {
      pid_t r = waitpid(g_helper_pid, &st, WNOHANG);
      if (r == g_helper_pid || r < 0) {
        reaped = 1;
        break;
      }
      sleep_ms(10);
    }
    // Phase 2: SIGTERM + bounded wait up to 400ms
    if (!reaped) {
      (void)kill(g_helper_pid, SIGTERM);
      for (int i = 0; i < 40; i++) {
        pid_t r = waitpid(g_helper_pid, &st, WNOHANG);
        if (r == g_helper_pid || r < 0) {
          reaped = 1;
          break;
        }
        sleep_ms(10);
      }
    }
    // Phase 3: SIGKILL + bounded reap up to 500ms
    if (!reaped) {
      (void)kill(g_helper_pid, SIGKILL);
      for (int i = 0; i < 50; i++) {
        pid_t r = waitpid(g_helper_pid, &st, WNOHANG);
        if (r == g_helper_pid || r < 0) {
          break;
        }
        sleep_ms(10);
      }
    }
    g_helper_pid = -1;
  }
}

int32_t fool_helper_start(
    const uint8_t *script_b, int32_t script_len,
    const uint8_t *wasm_b, int32_t wasm_len,
    const uint8_t *sha_b, int32_t sha_len,
    const uint8_t *prov_b, int32_t prov_len) {
  signal(SIGPIPE, SIG_IGN);
  fool_helper_stop();
  g_adapter_class = 0;

  char *script = dup_bytes_cstr(script_b, script_len);
  char *wasm = dup_bytes_cstr(wasm_b, wasm_len);
  char *sha = dup_bytes_cstr(sha_b, sha_len);
  char *prov = dup_bytes_cstr(prov_b, prov_len);
  if (!script || !wasm || !sha || !prov) {
    free(script); free(wasm); free(sha); free(prov);
    return -1;
  }

  int p_in[2] = {-1, -1};
  int p_out[2] = {-1, -1};
  if (pipe(p_in) != 0 || pipe(p_out) != 0) {
    if (p_in[0] >= 0) { close(p_in[0]); close(p_in[1]); }
    if (p_out[0] >= 0) { close(p_out[0]); close(p_out[1]); }
    free(script); free(wasm); free(sha); free(prov);
    return -2;
  }

  pid_t pid = fork();
  if (pid < 0) {
    close(p_in[0]); close(p_in[1]);
    close(p_out[0]); close(p_out[1]);
    free(script); free(wasm); free(sha); free(prov);
    return -3;
  }

  if (pid == 0) {
    dup2(p_in[0], STDIN_FILENO);
    dup2(p_out[1], STDOUT_FILENO);
    close(p_in[0]); close(p_in[1]);
    close(p_out[0]); close(p_out[1]);
    if (prov_len > 0) {
      char *argv[] = {"node", script, "--wasm", wasm, "--sha256", sha, "--provenance", prov, NULL};
      execvp("node", argv);
    } else {
      char *argv[] = {"node", script, "--wasm", wasm, "--sha256", sha, NULL};
      execvp("node", argv);
    }
    _exit(127);
  }

  close(p_in[0]);
  close(p_out[1]);
  free(script); free(wasm); free(sha); free(prov);

  g_helper_pid = pid;
  g_to_helper_fd = p_in[1];
  g_from_helper_fd = p_out[0];

  char line[64];
  int32_t r = read_line_timeout(g_from_helper_fd, line, sizeof(line), 15000);
  if (r <= 0 || strcmp(line, "FOOL_HELPER_OK\n") != 0) {
    fool_helper_stop();
    return (r < 0) ? r : -4;
  }
  return (int32_t)g_helper_pid;
}

int32_t fool_helper_start_wgsl(
    const uint8_t *script_b, int32_t script_len,
    const uint8_t *wgsl_b, int32_t wgsl_len,
    const uint8_t *sha_b, int32_t sha_len,
    const uint8_t *prov_b, int32_t prov_len,
    int32_t require_hw) {
  signal(SIGPIPE, SIG_IGN);
  fool_helper_stop();
  g_adapter_class = 3;

  char *script = dup_bytes_cstr(script_b, script_len);
  char *wgsl = dup_bytes_cstr(wgsl_b, wgsl_len);
  char *sha = dup_bytes_cstr(sha_b, sha_len);
  char *prov = dup_bytes_cstr(prov_b, prov_len);
  if (!script || !wgsl || !sha || !prov) {
    free(script); free(wgsl); free(sha); free(prov);
    return -1;
  }

  int p_in[2] = {-1, -1};
  int p_out[2] = {-1, -1};
  if (pipe(p_in) != 0 || pipe(p_out) != 0) {
    if (p_in[0] >= 0) { close(p_in[0]); close(p_in[1]); }
    if (p_out[0] >= 0) { close(p_out[0]); close(p_out[1]); }
    free(script); free(wgsl); free(sha); free(prov);
    return -2;
  }

  pid_t pid = fork();
  if (pid < 0) {
    close(p_in[0]); close(p_in[1]);
    close(p_out[0]); close(p_out[1]);
    free(script); free(wgsl); free(sha); free(prov);
    return -3;
  }

  if (pid == 0) {
    dup2(p_in[0], STDIN_FILENO);
    dup2(p_out[1], STDOUT_FILENO);
    close(p_in[0]); close(p_in[1]);
    close(p_out[0]); close(p_out[1]);
    char *argv[12];
    int argc = 0;
    argv[argc++] = "python3";
    argv[argc++] = script;
    argv[argc++] = "--wgsl";
    argv[argc++] = wgsl;
    argv[argc++] = "--sha256";
    argv[argc++] = sha;
    if (prov_len > 0) {
      argv[argc++] = "--provenance";
      argv[argc++] = prov;
    }
    if (require_hw != 0) {
      argv[argc++] = "--require-hw";
    }
    argv[argc] = NULL;
    execvp("python3", argv);
    _exit(127);
  }

  close(p_in[0]);
  close(p_out[1]);
  free(script); free(wgsl); free(sha); free(prov);

  g_helper_pid = pid;
  g_to_helper_fd = p_in[1];
  g_from_helper_fd = p_out[0];

  char line[64];
  int32_t r = read_line_timeout(g_from_helper_fd, line, sizeof(line), 45000);
  if (r <= 0) {
    if (r == FOOL_ERR_NO_HW_GPU) {
      g_adapter_class = 1;
    }
    fool_helper_stop();
    return (r < 0) ? r : -4;
  }
  if (strcmp(line, "FOOL_HELPER_OK:software\n") == 0) {
    g_adapter_class = 1;
  } else if (strcmp(line, "FOOL_HELPER_OK:hardware\n") == 0) {
    g_adapter_class = 2;
  } else if (strcmp(line, "FOOL_HELPER_OK:unknown\n") == 0) {
    g_adapter_class = 3;
  } else {
    fool_helper_stop();
    return -4;
  }
  return (int32_t)g_helper_pid;
}

int32_t fool_helper_eval(
    int32_t mode,
    int32_t fn_id,
    int32_t iters,
    const uint32_t *states,
    const uint32_t *inputs,
    int32_t count,
    uint32_t *out,
    int64_t *out_compute_ns) {
  if (g_helper_pid <= 0 || g_to_helper_fd < 0 || g_from_helper_fd < 0) {
    return -10;
  }
  if (count < 0) return -11;
  uint32_t hdr[5];
  hdr[0] = 0x46424154u;
  hdr[1] = (uint32_t)mode;
  hdr[2] = (uint32_t)fn_id;
  hdr[3] = (uint32_t)iters;
  hdr[4] = (uint32_t)count;
  int32_t rc = write_all_fd_timeout(g_to_helper_fd, hdr, sizeof(hdr), g_timeout_ms);
  if (rc != 0) return rc;
  if (count > 0) {
    rc = write_all_fd_timeout(g_to_helper_fd, states, (size_t)count * sizeof(uint32_t), g_timeout_ms);
    if (rc != 0) return rc;
    rc = write_all_fd_timeout(g_to_helper_fd, inputs, (size_t)count * sizeof(uint32_t), g_timeout_ms);
    if (rc != 0) return rc;
  }
  uint32_t rhdr[5];
  rc = read_all_fd_timeout(g_from_helper_fd, rhdr, sizeof(rhdr), g_timeout_ms);
  if (rc != 0) return rc;
  if (rhdr[0] != 0x46424155u || rhdr[1] != 0u || rhdr[2] != (uint32_t)count) {
    return -16;
  }
  if (out_compute_ns) {
    uint64_t ns = ((uint64_t)rhdr[4] << 32) | (uint64_t)rhdr[3];
    out_compute_ns[0] = (int64_t)ns;
  }
  if (count > 0) {
    rc = read_all_fd_timeout(g_from_helper_fd, out, (size_t)count * sizeof(uint32_t), g_timeout_ms);
    if (rc != 0) return rc;
  }
  return 0;
}

int32_t fool_helper_crash_test(void) {
  if (g_helper_pid <= 0 || g_to_helper_fd < 0) return -1;
  uint32_t hdr[5] = {0x46424154u, 99u, 0u, 0u, 0u};
  if (write_all_fd_timeout(g_to_helper_fd, hdr, sizeof(hdr), 1000) != 0) {
    fool_helper_stop();
    return -2;
  }
  uint32_t rhdr[5];
  int32_t r = read_all_fd_timeout(g_from_helper_fd, rhdr, sizeof(rhdr), 2000);
  fool_helper_stop();
  return (r == FOOL_ERR_CRASH) ? 0 : -3;
}

int32_t fool_helper_eof_test(void) {
  if (g_helper_pid <= 0 || g_to_helper_fd < 0) return -1;
  uint32_t hdr[5] = {0x46424154u, 97u, 0u, 0u, 0u};
  if (write_all_fd_timeout(g_to_helper_fd, hdr, sizeof(hdr), 1000) != 0) {
    fool_helper_stop();
    return -2;
  }
  uint32_t rhdr[5];
  int32_t r = read_all_fd_timeout(g_from_helper_fd, rhdr, sizeof(rhdr), 2000);
  fool_helper_stop();
  return (r == FOOL_ERR_EOF) ? 0 : -3;
}

int32_t fool_helper_hang_test(int32_t timeout_ms) {
  if (g_helper_pid <= 0 || g_to_helper_fd < 0) return -1;
  pid_t child = g_helper_pid;
  int32_t saved_timeout = g_timeout_ms;
  fool_helper_set_timeout_ms(timeout_ms);
  uint32_t hdr[5] = {0x46424154u, 98u, 0u, 0u, 0u};
  if (write_all_fd_timeout(g_to_helper_fd, hdr, sizeof(hdr), 1000) != 0) {
    g_timeout_ms = saved_timeout;
    fool_helper_stop();
    return -2;
  }
  uint32_t rhdr[5];
  int32_t r = read_all_fd_timeout(g_from_helper_fd, rhdr, sizeof(rhdr), g_timeout_ms);
  g_timeout_ms = saved_timeout;
  fool_helper_stop();
  // Verify child was actually reaped / terminated (no orphan left alive)
  int alive = (kill(child, 0) == 0);
  return (r == FOOL_ERR_TIMEOUT && !alive) ? 0 : -3;
}

int64_t fool_helper_rss_kib(void) {
  return parse_pid_proc_kb(g_helper_pid, "status", "VmRSS:");
}

int64_t fool_helper_hwm_kib(void) {
  return parse_pid_proc_kb(g_helper_pid, "status", "VmHWM:");
}

int64_t fool_helper_pss_kib(void) {
  return parse_pid_proc_kb(g_helper_pid, "smaps_rollup", "Pss:");
}

int32_t fool_online_cpu_count(void) {
  return (int32_t)sysconf(_SC_NPROCESSORS_ONLN);
}

int32_t fool_host_cpu_count(void) {
  int32_t n = fool_online_cpu_count();
  return (n > 0) ? n : 1;
}

static inline uint32_t c_xorshift32_step(uint32_t state, uint32_t input) {
  uint32_t x = state ^ input;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  return x;
}

static inline uint32_t c_xorshift32_chain(uint32_t state, uint32_t input, int32_t iters) {
  uint32_t x = c_xorshift32_step(state, input);
  for (int32_t i = 1; i < iters; i++) {
    x = c_xorshift32_step(x, (uint32_t)i);
  }
  return x;
}

static inline uint32_t c_alt_mix32_step(uint32_t state, uint32_t input) {
  uint32_t x = state * 1664525u + input + 1013904223u;
  x ^= x >> 16;
  return x * 2246822519u;
}

static void eval_range(
    int32_t fn_id, int32_t iters,
    const uint32_t *states, const uint32_t *inputs, uint32_t *out,
    int32_t start, int32_t end) {
  if (fn_id == 1) {
    for (int32_t i = start; i < end; i++) {
      out[i] = c_xorshift32_step(states[i], inputs[i]);
    }
  } else if (fn_id == 2) {
    for (int32_t i = start; i < end; i++) {
      out[i] = c_xorshift32_chain(states[i], inputs[i], iters);
    }
  } else if (fn_id == 3) {
    for (int32_t i = start; i < end; i++) {
      out[i] = c_alt_mix32_step(states[i], inputs[i]);
    }
  }
}

typedef struct {
  int32_t fn_id;
  int32_t iters;
  const uint32_t *states;
  const uint32_t *inputs;
  uint32_t *out;
  int32_t start;
  int32_t end;
} WorkerArgs;

static void *worker_fn(void *arg) {
  WorkerArgs *w = (WorkerArgs *)arg;
  eval_range(w->fn_id, w->iters, w->states, w->inputs, w->out, w->start, w->end);
  return NULL;
}

static int32_t fool_native_cpu_eval_impl(
    int32_t fn_id,
    int32_t iters,
    const uint32_t *states,
    const uint32_t *inputs,
    int32_t count,
    uint32_t *out,
    int32_t threads,
    uint32_t fail_mask,
    int64_t *out_stats) {
  // Zero-initialize stats before validation so FFI errors or count == 0
  // never leak stale counters from a prior batch call.
  if (out_stats != NULL) {
    for (int i = 0; i < 8; i++) {
      out_stats[i] = 0;
    }
  }
  if (fn_id < 1 || fn_id > 3 || count < 0) return -1;
  if (count == 0) return 0;
  // Preserve existing threshold-before-cap order intentionally: Round 5 separates
  // execution observation from any future selection-rule change.
  if (threads <= 1 || (int64_t)count < (int64_t)threads * 64LL) {
    eval_range(fn_id, iters, states, inputs, out, 0, count);
    if (out_stats != NULL) {
      out_stats[0] = 1; // serial_call
      out_stats[6] = 1; // effective_threads (caller only)
      out_stats[7] = 1; // applied_thread_cap
    }
    return 0;
  }
  if (threads > 32) threads = 32;
  pthread_t tids[32];
  WorkerArgs args[32];
  uint8_t created[32];
  memset(created, 0, sizeof(created));
  int32_t chunk = (count + threads - 1) / threads;
  int32_t planned_slices = 0;
  int64_t workers_created = 0;
  int64_t worker_create_failures = 0;
  int64_t caller_fallback_slices = 0;
  for (int32_t t = 0; t < threads; t++) {
    int32_t s = t * chunk;
    if (s >= count) break;
    int32_t e = s + chunk;
    if (e > count) e = count;
    args[t].fn_id = fn_id;
    args[t].iters = iters;
    args[t].states = states;
    args[t].inputs = inputs;
    args[t].out = out;
    args[t].start = s;
    args[t].end = e;
    planned_slices = t + 1;
    if (t > 0) {
      int rc;
      if ((fail_mask & (1u << (uint32_t)t)) != 0u) {
        rc = EAGAIN;
      } else {
        rc = pthread_create(&tids[t], NULL, worker_fn, &args[t]);
      }
      if (rc == 0) {
        created[t] = 1;
        workers_created++;
      } else {
        worker_create_failures++;
        caller_fallback_slices++;
        eval_range(fn_id, iters, states, inputs, out, s, e);
      }
    }
  }
  eval_range(fn_id, iters, states, inputs, out, args[0].start, args[0].end);
  // Join every created worker across all planned slices rather than `t < launched`
  // so sparse pthread_create failures never skip joining higher-index workers.
  for (int32_t t = 1; t < planned_slices; t++) {
    if (created[t]) {
      pthread_join(tids[t], NULL);
    }
  }
  if (out_stats != NULL) {
    out_stats[0] = 0;                      // serial_call
    out_stats[1] = 1;                      // parallel_call
    out_stats[2] = workers_created;        // workers_created (excludes caller)
    out_stats[3] = worker_create_failures; // worker_create_failures
    out_stats[4] = caller_fallback_slices; // caller_fallback_slices
    out_stats[5] = 1;                      // caller_primary_slices (t == 0)
    out_stats[6] = 1 + workers_created;    // effective_threads (caller + workers)
    out_stats[7] = threads;                // applied_thread_cap
  }
  return 0;
}

int32_t fool_native_cpu_eval_with_stats(
    int32_t fn_id,
    int32_t iters,
    const uint32_t *states,
    const uint32_t *inputs,
    int32_t count,
    uint32_t *out,
    int32_t threads,
    int64_t *out_stats) {
  return fool_native_cpu_eval_impl(
      fn_id, iters, states, inputs, count, out, threads, 0u, out_stats);
}

int32_t fool_native_cpu_eval_test_fail_mask(
    int32_t fn_id,
    int32_t iters,
    const uint32_t *states,
    const uint32_t *inputs,
    int32_t count,
    uint32_t *out,
    int32_t threads,
    uint32_t fail_mask,
    int64_t *out_stats) {
  return fool_native_cpu_eval_impl(
      fn_id, iters, states, inputs, count, out, threads, fail_mask, out_stats);
}

int32_t fool_native_cpu_eval(
    int32_t fn_id,
    int32_t iters,
    const uint32_t *states,
    const uint32_t *inputs,
    int32_t count,
    uint32_t *out,
    int32_t threads) {
  return fool_native_cpu_eval_impl(
      fn_id, iters, states, inputs, count, out, threads, 0u, NULL);
}
