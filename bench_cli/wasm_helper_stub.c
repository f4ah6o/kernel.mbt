#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static pid_t g_helper_pid = -1;
static int g_to_helper_fd = -1;
static int g_from_helper_fd = -1;

static int write_all_fd(int fd, const void *buf, size_t len) {
  const uint8_t *p = (const uint8_t *)buf;
  size_t off = 0;
  while (off < len) {
    ssize_t n = write(fd, p + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    off += (size_t)n;
  }
  return 0;
}

static int read_all_fd(int fd, void *buf, size_t len) {
  uint8_t *p = (uint8_t *)buf;
  size_t off = 0;
  while (off < len) {
    ssize_t n = read(fd, p + off, len - off);
    if (n < 0) {
      if (errno == EINTR) continue;
      return -1;
    }
    if (n == 0) return -1;
    off += (size_t)n;
  }
  return 0;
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
    (void)write_all_fd(g_to_helper_fd, hdr, sizeof(hdr));
    close(g_to_helper_fd);
    g_to_helper_fd = -1;
  }
  if (g_from_helper_fd >= 0) {
    close(g_from_helper_fd);
    g_from_helper_fd = -1;
  }
  if (g_helper_pid > 0) {
    int st = 0;
    (void)waitpid(g_helper_pid, &st, 0);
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

  char ok_buf[15];
  if (read_all_fd(g_from_helper_fd, ok_buf, 15) != 0 ||
      memcmp(ok_buf, "FOOL_HELPER_OK\n", 15) != 0) {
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
  if (write_all_fd(g_to_helper_fd, hdr, sizeof(hdr)) != 0) return -12;
  if (count > 0) {
    if (write_all_fd(g_to_helper_fd, states, (size_t)count * sizeof(uint32_t)) != 0) return -13;
    if (write_all_fd(g_to_helper_fd, inputs, (size_t)count * sizeof(uint32_t)) != 0) return -14;
  }
  uint32_t rhdr[5];
  if (read_all_fd(g_from_helper_fd, rhdr, sizeof(rhdr)) != 0) return -15;
  if (rhdr[0] != 0x46424155u || rhdr[1] != 0u || rhdr[2] != (uint32_t)count) {
    return -16;
  }
  if (out_compute_ns) {
    uint64_t ns = ((uint64_t)rhdr[4] << 32) | (uint64_t)rhdr[3];
    out_compute_ns[0] = (int64_t)ns;
  }
  if (count > 0) {
    if (read_all_fd(g_from_helper_fd, out, (size_t)count * sizeof(uint32_t)) != 0) return -17;
  }
  return 0;
}

int32_t fool_helper_crash_test(void) {
  if (g_helper_pid <= 0 || g_to_helper_fd < 0) return -1;
  uint32_t hdr[5] = {0x46424154u, 99u, 0u, 0u, 0u};
  if (write_all_fd(g_to_helper_fd, hdr, sizeof(hdr)) != 0) return -2;
  int st = 0;
  (void)waitpid(g_helper_pid, &st, 0);
  // Attempt a follow-up read -> MUST fail closed
  uint32_t rhdr[5];
  int r = read_all_fd(g_from_helper_fd, rhdr, sizeof(rhdr));
  close(g_to_helper_fd);
  close(g_from_helper_fd);
  g_to_helper_fd = -1;
  g_from_helper_fd = -1;
  g_helper_pid = -1;
  return (r != 0) ? 0 : -3;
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

int32_t fool_host_cpu_count(void) {
  long n = sysconf(_SC_NPROCESSORS_ONLN);
  return (n > 0) ? (int32_t)n : 1;
}

static inline uint32_t c_xorshift32_step(uint32_t state, uint32_t input) {
  uint32_t x = state ^ input;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  return x;
}

static inline uint32_t c_xorshift32_chain(uint32_t state, uint32_t input, int32_t iters) {
  uint32_t x = state;
  uint32_t k = input;
  for (int32_t i = 0; i < iters; i++) {
    x = c_xorshift32_step(x, k);
    k += 0x9E3779B9u;
  }
  return x;
}

static inline uint32_t c_alt_mix32_step(uint32_t state, uint32_t input) {
  uint32_t x = state + input + 0x7F4A7C15u;
  x ^= x >> 16;
  x *= 0x85EBCA6Bu;
  x ^= x >> 13;
  return x;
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

int32_t fool_native_cpu_eval(
    int32_t fn_id,
    int32_t iters,
    const uint32_t *states,
    const uint32_t *inputs,
    int32_t count,
    uint32_t *out,
    int32_t threads) {
  if (fn_id < 1 || fn_id > 3 || count < 0) return -1;
  if (count == 0) return 0;
  if (threads <= 1 || count < threads * 64) {
    eval_range(fn_id, iters, states, inputs, out, 0, count);
    return 0;
  }
  if (threads > 32) threads = 32;
  pthread_t tids[32];
  WorkerArgs args[32];
  int32_t chunk = (count + threads - 1) / threads;
  int32_t launched = 0;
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
    if (t == 0) {
      // Run chunk 0 on calling thread after spawning workers
      launched = 1;
    } else {
      if (pthread_create(&tids[t], NULL, worker_fn, &args[t]) == 0) {
        launched++;
      } else {
        eval_range(fn_id, iters, states, inputs, out, s, e);
        args[t].start = -1;
      }
    }
  }
  eval_range(fn_id, iters, states, inputs, out, args[0].start, args[0].end);
  for (int32_t t = 1; t < launched; t++) {
    if (args[t].start >= 0) {
      pthread_join(tids[t], NULL);
    }
  }
  return 0;
}
