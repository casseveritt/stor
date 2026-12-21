/* BLAKE3 tree primitives for challenge-response: chunk chaining values, root, the
 * sibling path for one chunk, and its verification. Portable C, no dependencies, so
 * it builds on a PC, a Pi, or an ESP32 with ESP-IDF. Written from the BLAKE3 spec and
 * checked against blake3_tree.py (the pure-Python reference) and the blake3 library by
 * test_b3tree.py; the tree shape is defined by BLAKE3 itself, so any other
 * implementation can replace this one.
 *
 * Build:  cc -O3 -shared -fPIC -o libb3tree.so b3tree.c
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define CHUNK_LEN 1024
#define BLOCK_LEN 64
#define CHUNK_START 1u
#define CHUNK_END 2u
#define PARENT 4u
#define ROOT 8u

static const uint32_t IV[8] = {0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A,
                               0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19};

static const uint8_t SCHED[7][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8},
    {3, 4, 10, 12, 13, 2, 7, 14, 6, 5, 9, 0, 11, 15, 8, 1},
    {10, 7, 12, 9, 14, 3, 13, 15, 4, 0, 11, 2, 5, 8, 1, 6},
    {12, 13, 9, 11, 15, 10, 14, 8, 7, 2, 5, 3, 0, 1, 6, 4},
    {9, 14, 11, 5, 8, 12, 15, 1, 13, 3, 0, 10, 2, 6, 4, 7},
    {11, 15, 5, 0, 1, 9, 8, 6, 14, 10, 2, 12, 3, 4, 7, 13},
};

static inline uint32_t rotr(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

static inline uint32_t load32(const uint8_t *p) {
  return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static inline void store32(uint8_t *p, uint32_t w) {
  p[0] = (uint8_t)w; p[1] = (uint8_t)(w >> 8); p[2] = (uint8_t)(w >> 16); p[3] = (uint8_t)(w >> 24);
}

#define G(a, b, c, d, mx, my)                                                              \
  do {                                                                                     \
    s[a] = s[a] + s[b] + (mx); s[d] = rotr(s[d] ^ s[a], 16); s[c] = s[c] + s[d];           \
    s[b] = rotr(s[b] ^ s[c], 12); s[a] = s[a] + s[b] + (my); s[d] = rotr(s[d] ^ s[a], 8);  \
    s[c] = s[c] + s[d]; s[b] = rotr(s[b] ^ s[c], 7);                                       \
  } while (0)

/* One compression: 8-word chaining value in, 8-word chaining value out. */
static void compress(const uint32_t cv[8], const uint32_t m[16], uint64_t counter,
                     uint32_t block_len, uint32_t flags, uint32_t out[8]) {
  uint32_t s[16] = {cv[0], cv[1], cv[2], cv[3], cv[4], cv[5], cv[6], cv[7],
                    IV[0], IV[1], IV[2], IV[3], (uint32_t)counter, (uint32_t)(counter >> 32),
                    block_len, flags};
  for (int r = 0; r < 7; r++) {
    const uint8_t *k = SCHED[r];
    G(0, 4, 8, 12, m[k[0]], m[k[1]]);
    G(1, 5, 9, 13, m[k[2]], m[k[3]]);
    G(2, 6, 10, 14, m[k[4]], m[k[5]]);
    G(3, 7, 11, 15, m[k[6]], m[k[7]]);
    G(0, 5, 10, 15, m[k[8]], m[k[9]]);
    G(1, 6, 11, 12, m[k[10]], m[k[11]]);
    G(2, 7, 8, 13, m[k[12]], m[k[13]]);
    G(3, 4, 9, 14, m[k[14]], m[k[15]]);
  }
  for (int i = 0; i < 8; i++) out[i] = s[i] ^ s[i + 8];
}

/* Chaining value of one chunk (up to 1024 bytes) at chunk index `counter`. */
static void chunk_cv(const uint8_t *data, size_t len, uint64_t counter, uint32_t extra, uint8_t out[32]) {
  uint32_t cv[8], m[16];
  memcpy(cv, IV, sizeof cv);
  size_t nblocks = len ? (len + BLOCK_LEN - 1) / BLOCK_LEN : 1;
  for (size_t b = 0; b < nblocks; b++) {
    uint8_t blk[BLOCK_LEN] = {0};
    size_t off = b * BLOCK_LEN, bl = len > off ? len - off : 0;
    if (bl > BLOCK_LEN) bl = BLOCK_LEN;
    memcpy(blk, data + off, bl);
    for (int i = 0; i < 16; i++) m[i] = load32(blk + 4 * i);
    uint32_t flags = (b == 0 ? CHUNK_START : 0) | (b == nblocks - 1 ? (CHUNK_END | extra) : 0);
    compress(cv, m, counter, (uint32_t)bl, flags, cv);
  }
  for (int i = 0; i < 8; i++) store32(out + 4 * i, cv[i]);
}

static void parent_cv(const uint8_t l[32], const uint8_t r[32], uint32_t extra, uint8_t out[32]) {
  uint32_t m[16], o[8];
  for (int i = 0; i < 8; i++) { m[i] = load32(l + 4 * i); m[8 + i] = load32(r + 4 * i); }
  compress(IV, m, 0, BLOCK_LEN, PARENT | extra, o);
  for (int i = 0; i < 8; i++) store32(out + 4 * i, o[i]);
}

/* Largest power of two strictly less than n (BLAKE3's split rule), n >= 2. */
static size_t left_len(size_t n) {
  size_t x = 1;
  while (x * 2 < n) x *= 2;
  return x;
}

/* CV of a span of n >= 1 chunk CVs; `root` puts the ROOT flag on the top combine (n >= 2). */
static void subtree(const uint8_t *cvs, size_t n, int root, uint8_t out[32]) {
  if (n == 1) { memcpy(out, cvs, 32); return; }
  size_t l = left_len(n);
  uint8_t a[32], b[32];
  subtree(cvs, l, 0, a);
  subtree(cvs + 32 * l, n - l, 0, b);
  parent_cv(a, b, root ? ROOT : 0, out);
}

size_t b3t_nchunks(size_t len) { return len ? (len + CHUNK_LEN - 1) / CHUNK_LEN : 1; }

/* Hash `data`. Writes the root to `root32` and, if `cvs` is not NULL, the 32-byte chaining
 * value of every chunk (b3t_nchunks(len) of them) to `cvs`. Returns 0, or -1 if out of memory.
 * A single-chunk input has no non-root chunk CV that is also the root; its entry in `cvs` is
 * the non-root form and `root32` is the ROOT-flagged one. */
int b3t_hash(const uint8_t *data, size_t len, uint8_t *cvs, uint8_t *root32) {
  size_t n = b3t_nchunks(len);
  uint8_t *own = NULL;
  if (!cvs) {
    own = (uint8_t *)malloc(32 * n);
    if (!own) return -1;
    cvs = own;
  }
  for (size_t i = 0; i < n; i++) {
    size_t off = i * CHUNK_LEN, cl = len > off ? len - off : 0;
    if (cl > CHUNK_LEN) cl = CHUNK_LEN;
    chunk_cv(data + off, cl, i, 0, cvs + 32 * i);
  }
  if (n == 1) chunk_cv(data, len, 0, ROOT, root32);
  else subtree(cvs, n, 1, root32);
  free(own);
  return 0;
}

static size_t proof_rec(const uint8_t *cvs, size_t n, size_t idx, uint8_t *sibs) {
  if (n == 1) return 0;
  size_t l = left_len(n), cnt;
  uint8_t sib[32];
  if (idx < l) { cnt = proof_rec(cvs, l, idx, sibs); subtree(cvs + 32 * l, n - l, 0, sib); }
  else { cnt = proof_rec(cvs + 32 * l, n - l, idx - l, sibs); subtree(cvs, l, 0, sib); }
  memcpy(sibs + 32 * cnt, sib, 32);
  return cnt + 1;
}

/* Sibling path for chunk `idx` of n chunks, deepest first, up to just below the root.
 * `sibs` needs room for 32 * 64 bytes. Returns the number of siblings. */
size_t b3t_proof(const uint8_t *cvs, size_t n, size_t idx, uint8_t *sibs) {
  return proof_rec(cvs, n, idx, sibs);
}

/* Check that chunk `idx` (of n) with this sibling path folds up to `root32`. Returns 1 if so. */
int b3t_verify(const uint8_t *chunk, size_t chunk_len, size_t idx, size_t n,
               const uint8_t *sibs, size_t nsib, const uint8_t *root32) {
  if (idx >= n || chunk_len > CHUNK_LEN) return 0;
  int path[64], depth = 0;  /* root to leaf: 1 if the target is in the left half */
  size_t m = n, t = idx;
  while (m > 1) {
    size_t l = left_len(m);
    int in_left = t < l;
    path[depth++] = in_left;
    if (in_left) m = l; else { m -= l; t -= l; }
  }
  if ((size_t)depth != nsib) return 0;
  uint8_t cur[32], nxt[32];
  chunk_cv(chunk, chunk_len, idx, depth == 0 ? ROOT : 0, cur);
  for (size_t i = 0; i < nsib; i++) {
    const uint8_t *sib = sibs + 32 * i;
    int in_left = path[depth - 1 - (int)i];
    uint32_t extra = (i == nsib - 1) ? ROOT : 0;
    if (in_left) parent_cv(cur, sib, extra, nxt); else parent_cv(sib, cur, extra, nxt);
    memcpy(cur, nxt, 32);
  }
  return memcmp(cur, root32, 32) == 0;
}
