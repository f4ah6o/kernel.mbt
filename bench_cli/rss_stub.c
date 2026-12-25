#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static int64_t parse_proc_kb(const char *path, const char *prefix) {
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

int64_t kernel_bench_rss_kib(void) {
  return parse_proc_kb("/proc/self/status", "VmRSS:");
}

int64_t kernel_bench_hwm_kib(void) {
  return parse_proc_kb("/proc/self/status", "VmHWM:");
}

int64_t kernel_bench_pss_kib(void) {
  return parse_proc_kb("/proc/self/smaps_rollup", "Pss:");
}

int64_t kernel_bench_now_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
  return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

int64_t kernel_bench_cpu_ns(void) {
  struct timespec ts;
  if (clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &ts) != 0) return 0;
  return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
}

void kernel_bench_exit(int32_t code) {
  fflush(stdout);
  fflush(stderr);
  exit((int)code);
}
