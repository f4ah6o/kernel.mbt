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

/* ------------------------------------------------------------------ */
/* Bounded streaming evidence writer with incremental SHA-256.        */
/* ------------------------------------------------------------------ */

typedef struct {
  uint32_t state[8];
  uint64_t bitlen;
  uint8_t data[64];
  size_t datalen;
} ks_sha256_ctx;

static const uint32_t ks_sha256_k[64] = {
    0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
    0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
    0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
    0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
    0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
    0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
    0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
    0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
    0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
    0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
    0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
    0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
    0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
    0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
    0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
    0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u,
};

static inline uint32_t ks_rotr(uint32_t x, uint32_t n) {
  return (x >> n) | (x << (32u - n));
}

static void ks_sha256_transform(ks_sha256_ctx *ctx, const uint8_t data[64]) {
  uint32_t m[64];
  for (int i = 0; i < 16; i++) {
    m[i] = ((uint32_t)data[i * 4] << 24) | ((uint32_t)data[i * 4 + 1] << 16) |
           ((uint32_t)data[i * 4 + 2] << 8) | (uint32_t)data[i * 4 + 3];
  }
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = ks_rotr(m[i - 15], 7) ^ ks_rotr(m[i - 15], 18) ^ (m[i - 15] >> 3);
    uint32_t s1 = ks_rotr(m[i - 2], 17) ^ ks_rotr(m[i - 2], 19) ^ (m[i - 2] >> 10);
    m[i] = m[i - 16] + s0 + m[i - 7] + s1;
  }
  uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
  uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
  for (int i = 0; i < 64; i++) {
    uint32_t S1 = ks_rotr(e, 6) ^ ks_rotr(e, 11) ^ ks_rotr(e, 25);
    uint32_t ch = (e & f) ^ ((~e) & g);
    uint32_t temp1 = h + S1 + ch + ks_sha256_k[i] + m[i];
    uint32_t S0 = ks_rotr(a, 2) ^ ks_rotr(a, 13) ^ ks_rotr(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t temp2 = S0 + maj;
    h = g; g = f; f = e; e = d + temp1;
    d = c; c = b; b = a; a = temp1 + temp2;
  }
  ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
  ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void ks_sha256_init(ks_sha256_ctx *ctx) {
  ctx->datalen = 0;
  ctx->bitlen = 0;
  ctx->state[0] = 0x6a09e667u; ctx->state[1] = 0xbb67ae85u;
  ctx->state[2] = 0x3c6ef372u; ctx->state[3] = 0xa54ff53au;
  ctx->state[4] = 0x510e527fu; ctx->state[5] = 0x9b05688cu;
  ctx->state[6] = 0x1f83d9abu; ctx->state[7] = 0x5be0cd19u;
}

static void ks_sha256_update(ks_sha256_ctx *ctx, const uint8_t *data, size_t len) {
  for (size_t i = 0; i < len; i++) {
    ctx->data[ctx->datalen++] = data[i];
    if (ctx->datalen == 64) {
      ks_sha256_transform(ctx, ctx->data);
      ctx->bitlen += 512;
      ctx->datalen = 0;
    }
  }
}

static void ks_sha256_final(ks_sha256_ctx *ctx, uint8_t hash[32]) {
  size_t i = ctx->datalen;
  if (ctx->datalen < 56) {
    ctx->data[i++] = 0x80;
    while (i < 56) ctx->data[i++] = 0x00;
  } else {
    ctx->data[i++] = 0x80;
    while (i < 64) ctx->data[i++] = 0x00;
    ks_sha256_transform(ctx, ctx->data);
    memset(ctx->data, 0, 56);
  }
  ctx->bitlen += (uint64_t)ctx->datalen * 8u;
  ctx->data[63] = (uint8_t)(ctx->bitlen);
  ctx->data[62] = (uint8_t)(ctx->bitlen >> 8);
  ctx->data[61] = (uint8_t)(ctx->bitlen >> 16);
  ctx->data[60] = (uint8_t)(ctx->bitlen >> 24);
  ctx->data[59] = (uint8_t)(ctx->bitlen >> 32);
  ctx->data[58] = (uint8_t)(ctx->bitlen >> 40);
  ctx->data[57] = (uint8_t)(ctx->bitlen >> 48);
  ctx->data[56] = (uint8_t)(ctx->bitlen >> 56);
  ks_sha256_transform(ctx, ctx->data);
  for (i = 0; i < 4; i++) {
    hash[i] = (uint8_t)((ctx->state[0] >> (24 - i * 8)) & 0xffu);
    hash[i + 4] = (uint8_t)((ctx->state[1] >> (24 - i * 8)) & 0xffu);
    hash[i + 8] = (uint8_t)((ctx->state[2] >> (24 - i * 8)) & 0xffu);
    hash[i + 12] = (uint8_t)((ctx->state[3] >> (24 - i * 8)) & 0xffu);
    hash[i + 16] = (uint8_t)((ctx->state[4] >> (24 - i * 8)) & 0xffu);
    hash[i + 20] = (uint8_t)((ctx->state[5] >> (24 - i * 8)) & 0xffu);
    hash[i + 24] = (uint8_t)((ctx->state[6] >> (24 - i * 8)) & 0xffu);
    hash[i + 28] = (uint8_t)((ctx->state[7] >> (24 - i * 8)) & 0xffu);
  }
}

typedef struct {
  FILE *f;
  ks_sha256_ctx sha;
  int64_t bytes;
  int failed;
} ks_stream;

int64_t kernel_stream_open(const uint8_t *path, int32_t len) {
  if (!path || len < 0) return -1;
  char *p = (char *)malloc((size_t)len + 1);
  if (!p) return -1;
  memcpy(p, path, (size_t)len);
  p[len] = '\0';
  FILE *f = fopen(p, "wb");
  free(p);
  if (!f) return -1;
  ks_stream *s = (ks_stream *)calloc(1, sizeof(ks_stream));
  if (!s) {
    fclose(f);
    return -1;
  }
  s->f = f;
  ks_sha256_init(&s->sha);
  s->bytes = 0;
  s->failed = 0;
  return (int64_t)(intptr_t)s;
}

int64_t kernel_stream_write(int64_t handle, const uint8_t *data, int32_t len) {
  ks_stream *s = (ks_stream *)(intptr_t)handle;
  if (!s || s->failed || len < 0) return -1;
  if (len > 0) {
    if (!data) return -1;
    size_t w = fwrite(data, 1, (size_t)len, s->f);
    if (w != (size_t)len) {
      s->failed = 1;
      return -1;
    }
    ks_sha256_update(&s->sha, data, (size_t)len);
    s->bytes += (int64_t)len;
  }
  return (int64_t)len;
}

int64_t kernel_stream_finish(int64_t handle, uint8_t *out32) {
  ks_stream *s = (ks_stream *)(intptr_t)handle;
  if (!s) return -1;
  int64_t total = s->bytes;
  uint8_t hash[32];
  ks_sha256_final(&s->sha, hash);
  if (out32) memcpy(out32, hash, 32);
  if (fflush(s->f) != 0) s->failed = 1;
  if (fclose(s->f) != 0) s->failed = 1;
  int failed = s->failed;
  free(s);
  return failed ? -1 : total;
}
