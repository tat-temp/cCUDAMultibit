// kernel.cu — Phase-6 CUDA backend for mbcrack (RTX 5090 / sm_120).
//
// Optimizations vs the Phase-4 skeleton:
//   1. AES-256 T-tables (Td0..Td3 + S-boxes) staged into SHARED memory once per block.
//   2. a3 amplifier: one thread per BASE word (mask positions 1..L-1); an inner loop walks
//      the fastest-varying position 0. Charset decode, key1 MD5 message assembly, and table
//      staging are all amortized across the inner charset (hashcat's w0l|w0r trick).
//   3. key1 = MD5(pw||salt) message is built once per base; only M[0]'s low byte changes.
//   4. __launch_bounds__ to bound registers; single __syncthreads (table staging only).
//
// Every candidate goes through the SAME math as src/pipeline_ref.h (the g++-validated CPU
// reference) -- verified bit-identical in the Phase-6 stub tests.
//
// Build: nvcc -O3 -use_fast_math -DUSE_CUDA -arch=sm_120 -Isrc src/main.cpp src/kernel.cu -o mbcrack
#include <cuda_runtime.h>
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <vector>
#include "pipeline.cuh"      // dev_finish_from_key1, AesShared, md5/aes/verify
#include "cuda_backend.h"    // host Target/Mask/CrackResult

namespace mb {

#define MB_MAX_LEN 32
#define MB_MAX_CS  1024
#ifndef MB_THREADS
#define MB_THREADS 256                  // block size; build knob: make THREADS=256|512 (hashcat uses 512)
#endif
#ifndef MB_MINBLOCKS
#define MB_MINBLOCKS 1                  // __launch_bounds__ minBlocksPerMP; build knob: make MINBLOCKS=1|2|3
#endif                                 // default 1: measured fastest on RTX 5090 (register/spill-bound)

// P2 (optional): -DMB_FIXED_LEN=N bakes the password length in at compile time so the MD5 KDF
// message assembly constant-folds (mbcrack_l7..l16 binaries). Absent => runtime length (default).
#ifdef MB_FIXED_LEN
  #if (MB_FIXED_LEN) < 1 || (MB_FIXED_LEN) > MB_MAX_LEN
    #error "MB_FIXED_LEN must be in [1, MB_MAX_LEN]"
  #endif
#endif

// ---- constant memory: target + mask ----
__constant__ uint8_t  c_salt[8];
__constant__ uint8_t  c_data[32];
__constant__ uint8_t  c_cs_data[MB_MAX_CS];
__constant__ uint32_t c_cs_off[MB_MAX_LEN];
__constant__ uint32_t c_cs_len[MB_MAX_LEN];
__constant__ int      c_pw_len;
__constant__ uint32_t c_n0;             // size of position-0 charset (inner loop)
__constant__ uint32_t c_cs0_off;        // offset of position-0 charset in c_cs_data

// ---- AES tables in global memory (staged to shared each block) ----
__device__ uint32_t g_Td0[256], g_Td1[256], g_Td2[256], g_Td3[256];
__device__ uint32_t g_IMC0[256], g_IMC1[256], g_IMC2[256], g_IMC3[256];   // P1: InvMixColumns schedule tables
__device__ uint8_t  g_sbox[256], g_isbox[256];

struct DevResult { int found; unsigned long long index; uint8_t pw[32]; int kind; };
__device__ DevResult d_res;

// base index in [base_begin, base_begin+base_count); each base fans out over c_n0 candidates.
__launch_bounds__(MB_THREADS, MB_MINBLOCKS)
__global__ void crack_kernel(uint64_t base_begin, uint64_t base_count)
{
#if defined(MB_BANK_PIN)
    // Bank-pinned Td0: a 32-wide column-major replica (entry v at [v*32 + lane]) so every warp lane
    // hits its own bank -> conflict-free (R=1.0) decrypt gathers. Td1..3 come from register rotates.
    // 32 KB + IMC0..3 (4 KB) + sboxes (0.5 KB) = ~36 KB static shared (under the 48 KB cap).
    __shared__ uint32_t sTd0p[256*32];
    __shared__ uint32_t sIMC0[256], sIMC1[256], sIMC2[256], sIMC3[256];
    __shared__ uint8_t  sS[256], sIS[256];
    for (int idx = threadIdx.x; idx < 256*32; idx += blockDim.x) sTd0p[idx] = g_Td0[idx >> 5];  // replicate 32-wide
    for (int i = threadIdx.x; i < 256; i += blockDim.x) {
        sIMC0[i]=g_IMC0[i]; sIMC1[i]=g_IMC1[i]; sIMC2[i]=g_IMC2[i]; sIMC3[i]=g_IMC3[i];
        sS[i]=g_sbox[i];  sIS[i]=g_isbox[i];
    }
    __syncthreads();

    AesShared tb; tb.Td0=sTd0p; tb.Td1=sTd0p; tb.Td2=sTd0p; tb.Td3=sTd0p;   // Td1..3 unused (rotated from Td0)
    tb.IMC0=sIMC0; tb.IMC1=sIMC1; tb.IMC2=sIMC2; tb.IMC3=sIMC3; tb.sbox=sS; tb.isbox=sIS;
#else
    __shared__ uint32_t sTd0[256], sTd1[256], sTd2[256], sTd3[256];
    __shared__ uint32_t sIMC0[256], sIMC1[256], sIMC2[256], sIMC3[256];   // P1
    __shared__ uint8_t  sS[256], sIS[256];
    for (int i = threadIdx.x; i < 256; i += blockDim.x) {
        sTd0[i]=g_Td0[i]; sTd1[i]=g_Td1[i]; sTd2[i]=g_Td2[i]; sTd3[i]=g_Td3[i];
        sIMC0[i]=g_IMC0[i]; sIMC1[i]=g_IMC1[i]; sIMC2[i]=g_IMC2[i]; sIMC3[i]=g_IMC3[i];
        sS[i]=g_sbox[i];  sIS[i]=g_isbox[i];
    }
    __syncthreads();

    AesShared tb; tb.Td0=sTd0; tb.Td1=sTd1; tb.Td2=sTd2; tb.Td3=sTd3;
    tb.IMC0=sIMC0; tb.IMC1=sIMC1; tb.IMC2=sIMC2; tb.IMC3=sIMC3; tb.sbox=sS; tb.isbox=sIS;
#endif

#ifdef MB_FIXED_LEN
    constexpr int  L  = MB_FIXED_LEN;   // P2: compile-time length -> d_md5 message words + their adds constant-fold
#else
    const int      L  = c_pw_len;       // runtime length (this build handles any mask length)
#endif
    const uint32_t n0 = c_n0;
    const uint64_t stride = (uint64_t)gridDim.x * blockDim.x;

    for (uint64_t base = base_begin + (uint64_t)blockIdx.x * blockDim.x + threadIdx.x;
         base < base_begin + base_count; base += stride)
    {
        if (d_res.found) return;

        // decode mask positions 1..L-1 from the base index (position 0 varies in the inner loop)
#ifdef MB_PACK_PW8
        // Packed-pw (L==8): accumulate positions 1..7 straight into two LE words instead of a
        // pw[] byte array, so pw is never a runtime-indexed, address-taken LOCAL buffer. Rolled
        // (unroll 1) keeps the 7 odometer steps scalar -> no register bloat. byte0 stays 0 here;
        // it varies in the inner loop as the low byte of word0.
        uint32_t pw_w0 = 0, pw_w1 = 0;
        uint64_t x = base;
        #pragma unroll 1
        for (int i = 1; i < L; i++) {
            uint32_t k = c_cs_len[i];
            uint8_t ci = c_cs_data[c_cs_off[i] + (uint32_t)(x % k)];
            if (i < 4) pw_w0 |= (uint32_t)ci << (8 * i);
            else       pw_w1 |= (uint32_t)ci << (8 * (i - 4));
            x /= k;
        }

        // hoist: build key1's MD5 message once; only M1[0]'s low byte changes per inner step.
        uint32_t M1[16];
        d_md5_buildM_key1_w(pw_w0, pw_w1, c_salt, M1);
        const uint32_t M0base = M1[0] & 0xffffff00u;   // == pw_w0 (byte0 still 0)

        for (uint32_t c0 = 0; c0 < n0; c0++) {
            const uint8_t ch = c_cs_data[c_cs0_off + c0];
            const uint32_t w0 = M0base | ch;     // this candidate's pw word0 (byte0 = pw[0] = ch)
            M1[0] = w0;

            uint8_t d1[16];
            d_md5_compress(M1, d1);              // key1

            int k = dev_finish_from_key1(d1, c_salt, c_data, w0, pw_w1, tb, threadIdx.x & 31u);
            if (k) {
                const uint64_t idx = base * (uint64_t)n0 + c0;
                if (atomicCAS(&d_res.found, 0, 1) == 0) {
                    d_res.index = idx; d_res.kind = k;
                    // unpack the 2 words into global d_res.pw at CONST indices (no local pw[])
                    d_res.pw[0]=(uint8_t)w0;        d_res.pw[1]=(uint8_t)(w0>>8);
                    d_res.pw[2]=(uint8_t)(w0>>16);  d_res.pw[3]=(uint8_t)(w0>>24);
                    d_res.pw[4]=(uint8_t)pw_w1;     d_res.pw[5]=(uint8_t)(pw_w1>>8);
                    d_res.pw[6]=(uint8_t)(pw_w1>>16);d_res.pw[7]=(uint8_t)(pw_w1>>24);
                }
                return;
            }
        }
#else
        uint8_t pw[MB_MAX_LEN];
        uint64_t x = base;
        #pragma unroll 1
        for (int i = 1; i < L; i++) {
            uint32_t k = c_cs_len[i];
            pw[i] = c_cs_data[c_cs_off[i] + (uint32_t)(x % k)];
            x /= k;
        }
        pw[0] = 0;

        // hoist: build key1's MD5 message once; only M[0]'s low byte changes per inner step.
        uint32_t M1[16];
        d_md5_buildM(pw, L, c_salt, 8, nullptr, 0, M1);
        const uint32_t M0base = M1[0] & 0xffffff00u;

        for (uint32_t c0 = 0; c0 < n0; c0++) {
            const uint8_t ch = c_cs_data[c_cs0_off + c0];
            pw[0] = ch;
            M1[0] = M0base | ch;                 // pw[0] == message byte 0 == low 8 bits of M[0]

            uint8_t d1[16];
            d_md5_compress(M1, d1);              // key1

            int k = dev_finish_from_key1(d1, c_salt, c_data, pw, L, tb, threadIdx.x & 31u);
            if (k) {
                const uint64_t idx = base * (uint64_t)n0 + c0;
                if (atomicCAS(&d_res.found, 0, 1) == 0) {
                    d_res.index = idx; d_res.kind = k;
                    for (int i = 0; i < L; i++) d_res.pw[i] = pw[i];
                }
                return;
            }
        }
#endif
    }
}

// ---- host launcher ----
static void upload_tables() {
    AesTd t; aes_build_tables(t);
    cudaMemcpyToSymbol(g_Td0, t.Td0, sizeof(t.Td0));
    cudaMemcpyToSymbol(g_Td1, t.Td1, sizeof(t.Td1));
    cudaMemcpyToSymbol(g_Td2, t.Td2, sizeof(t.Td2));
    cudaMemcpyToSymbol(g_Td3, t.Td3, sizeof(t.Td3));
    cudaMemcpyToSymbol(g_IMC0, t.IMC0, sizeof(t.IMC0));   // P1
    cudaMemcpyToSymbol(g_IMC1, t.IMC1, sizeof(t.IMC1));
    cudaMemcpyToSymbol(g_IMC2, t.IMC2, sizeof(t.IMC2));
    cudaMemcpyToSymbol(g_IMC3, t.IMC3, sizeof(t.IMC3));
    cudaMemcpyToSymbol(g_sbox, t.sbox, 256);
    cudaMemcpyToSymbol(g_isbox, t.isbox, 256);
}

// Wave-aligned grid. A "wave" is one full set of resident blocks = SMs * blocksPerSM, where
// blocksPerSM is the kernel's ACTUAL occupancy (registers + shared), queried at runtime rather
// than assumed. We size the grid to a whole number of waves so grid % (SMs * blocksPerSM) == 0:
// the final wave is always 100% full, never a ragged tail that leaves SMs idle. We target the
// prior ~SMs*32 block count for scheduler elasticity, rounded down to whole waves. The champion
// is 2 blocks/SM -> 340-block waves -> 16 waves -> grid 5440 on a 170-SM 5090 (identical to the
// old hard-coded SMs*32); the query keeps it exact for any other occupancy the kernel lands at.
static int wave_aligned_grid(const cudaDeviceProp& prop, int block) {
    int blocksPerSM = 0;
    if (cudaOccupancyMaxActiveBlocksPerMultiprocessor(&blocksPerSM, crack_kernel, block, 0)
            != cudaSuccess || blocksPerSM < 1)
        blocksPerSM = 1;                                  // conservative: 1 wave-unit per SM
    const int wave  = prop.multiProcessorCount * blocksPerSM;   // resident blocks per full wave
    int       waves = 32 / blocksPerSM;                         // keep grid ~= the prior SMs*32
    if (waves < 1) waves = 1;
    return wave * waves;                                        // exact multiple of wave => 100% wave util
}

CrackResult cuda_crack(const Target& t, const Mask& m,
                       uint64_t skip, uint64_t count, int device_id)
{
    CrackResult out;
    cudaError_t err = cudaSetDevice(device_id);
    if (err != cudaSuccess) { fprintf(stderr, "cudaSetDevice: %s\n", cudaGetErrorString(err)); out.error = true; return out; }

    cudaDeviceProp prop;
    err = cudaGetDeviceProperties(&prop, device_id);
    if (err != cudaSuccess) { fprintf(stderr, "cudaGetDeviceProperties: %s\n", cudaGetErrorString(err)); out.error = true; return out; }
    printf("device: %s  sm_%d%d  SMs=%d\n", prop.name, prop.major, prop.minor, prop.multiProcessorCount);

    const int L = m.length();
    if (L < 1 || L > MB_MAX_LEN) { fprintf(stderr, "mask length %d out of range\n", L); out.error = true; return out; }
#ifdef MB_FIXED_LEN
    if (L != MB_FIXED_LEN) {
        fprintf(stderr, "this build (mbcrack_l%d) only supports mask length %d, got %d; use runtime mbcrack or mbcrack_l%d\n",
                MB_FIXED_LEN, MB_FIXED_LEN, L, L);
        out.error = true; return out;
    }
#endif

    // flatten per-position charsets
    std::vector<uint8_t> cs_data;
    uint32_t cs_off[MB_MAX_LEN], cs_len[MB_MAX_LEN];
    for (int i = 0; i < L; i++) {
        cs_off[i] = (uint32_t)cs_data.size();
        cs_len[i] = (uint32_t)m.pos[i].size();
        for (char c : m.pos[i]) cs_data.push_back((uint8_t)c);
    }
    if (cs_data.size() > MB_MAX_CS) { fprintf(stderr, "flattened charset too big (%zu)\n", cs_data.size()); out.error = true; return out; }

    const uint32_t n0 = cs_len[0];
    const uint32_t cs0_off = cs_off[0];

    upload_tables();
    cudaMemcpyToSymbol(c_salt, t.salt, 8);
    cudaMemcpyToSymbol(c_data, t.data, 32);
    cudaMemcpyToSymbol(c_cs_data, cs_data.data(), cs_data.size());
    cudaMemcpyToSymbol(c_cs_off, cs_off, sizeof(uint32_t) * L);
    cudaMemcpyToSymbol(c_cs_len, cs_len, sizeof(uint32_t) * L);
    cudaMemcpyToSymbol(c_pw_len, &L, sizeof(int));
    cudaMemcpyToSymbol(c_n0, &n0, sizeof(uint32_t));
    cudaMemcpyToSymbol(c_cs0_off, &cs0_off, sizeof(uint32_t));

    DevResult init; memset(&init, 0, sizeof(init));
    cudaMemcpyToSymbol(d_res, &init, sizeof(init));

    // idx-space [skip, skip+count) -> base-space, rounded OUT to whole bases (n0 boundary).
    // Over-covers <= n0-1 candidates at each end (harmless for a cracker); note it in output.
    const uint64_t base_begin = skip / n0;
    const uint64_t base_end   = (skip + count + n0 - 1) / n0;
    const uint64_t n_base     = base_end - base_begin;

    // Launch geometry. grid is wave-aligned (an exact whole number of SMs*blocksPerSM resident-
    // block waves), so grid % (SMs*blocksPerSM) == 0 and no ragged final wave leaves SMs idle.
    // Each launch is candidate-budgeted rather than a fixed base count, so wall-time per launch is
    // ~mask-independent and safely under any TDR watchdog (WSL2/WDDM applies the Windows ~2 s
    // limit): TARGET_CANDS/n0 bases * n0 ~ 2.1e9 candidates ~ 0.15-0.2 s/launch at ~12 GH/s,
    // holding for n0 from ~10 (?d) to ~95 (?a).
    const int block = MB_THREADS;
    const int grid  = wave_aligned_grid(prop, block);
    const uint64_t TARGET_CANDS_PER_LAUNCH = 1ull << 31;    // ~2.1e9 candidates/launch
    uint64_t BASE_CHUNK = TARGET_CANDS_PER_LAUNCH / (uint64_t)n0;
    if (BASE_CHUNK < 1) BASE_CHUNK = 1;

#ifdef MB_NAIVE_HOST
    // A/B baseline ONLY (pre-5bb0c9b host loop): 4.19M-base chunks + full cudaDeviceSynchronize drain
    // + synchronous pageable full-struct readback + unthrottled printf/fflush on EVERY launch. Same
    // (trunc) kernel + grid as the overlap path, so --crack-bench isolates the host-loop change.
    {
        const uint64_t NAIVE_CHUNK = 1ull << 22;            // old 4M bases/launch (== --benchmark chunk)
        for (uint64_t done = 0; done < n_base; done += NAIVE_CHUNK) {
            const uint64_t this_bases = std::min<uint64_t>(NAIVE_CHUNK, n_base - done);
            crack_kernel<<<grid, block>>>(base_begin + done, this_bases);
            err = cudaGetLastError();
            if (err != cudaSuccess) { fprintf(stderr, "kernel launch: %s\n", cudaGetErrorString(err)); out.error = true; break; }
            err = cudaDeviceSynchronize();
            if (err != cudaSuccess) { fprintf(stderr, "kernel: %s\n", cudaGetErrorString(err)); out.error = true; break; }
            DevResult r; cudaMemcpyFromSymbol(&r, d_res, sizeof(r));
            if (r.found) {
                out.found = true; out.index = r.index; out.kind = r.kind; out.pw_len = L;
                for (int i = 0; i < L; i++) out.pw[i] = r.pw[i];
                break;
            }
            printf("  ...%.1f%%\r", 100.0 * (double)(done + this_bases) / (double)n_base);
            fflush(stdout);
        }
        return out;
    }
#endif

    // Host-overlap pipeline (single default stream, depth 2). Per launch i: fire the kernel,
    // async-snapshot the 4-byte found flag, record an event, then check launch i-1's already-
    // complete snapshot. Because kernel i is enqueued before we block on i-1's event, the GPU
    // never drains between launches and the host round trip (found check + next launch) overlaps
    // kernel i -- matching the back-to-back --benchmark path instead of the old
    // sync+pageable-readback+printf-per-launch stall. The snapshot only triggers an early stop;
    // the authoritative full-struct result is read once, after the loop. Single ordered stream =>
    // no d_res race and today's across-launch (lowest-range-first) determinism is preserved.
    int*        h_found[2] = { nullptr, nullptr };
    cudaEvent_t ev[2]      = { nullptr, nullptr };
    auto cleanup = [&]() {
        for (int s = 0; s < 2; s++) {
            if (ev[s])      cudaEventDestroy(ev[s]);
            if (h_found[s]) cudaFreeHost(h_found[s]);
        }
    };
    for (int s = 0; s < 2; s++) {
        if (cudaMallocHost(&h_found[s], sizeof(int)) != cudaSuccess ||
            cudaEventCreateWithFlags(&ev[s], cudaEventDisableTiming) != cudaSuccess) {
            fprintf(stderr, "pinned/event alloc failed\n"); out.error = true; cleanup(); return out;
        }
        *h_found[s] = 0;
    }

    auto last_print = std::chrono::steady_clock::now();
    bool stop = false;
    uint64_t launch_i = 0;
    for (uint64_t done = 0; done < n_base && !stop; done += BASE_CHUNK, launch_i++) {
        const uint64_t this_bases = std::min<uint64_t>(BASE_CHUNK, n_base - done);
        const int cur = (int)(launch_i & 1);

        crack_kernel<<<grid, block>>>(base_begin + done, this_bases);
        err = cudaGetLastError();                              // launch-config failure, immediately
        if (err != cudaSuccess) { fprintf(stderr, "kernel launch: %s\n", cudaGetErrorString(err)); out.error = true; break; }
        err = cudaMemcpyFromSymbolAsync(h_found[cur], d_res, sizeof(int), 0, cudaMemcpyDeviceToHost, 0);
        if (err != cudaSuccess) { fprintf(stderr, "async readback: %s\n", cudaGetErrorString(err)); out.error = true; break; }
        err = cudaEventRecord(ev[cur], 0);
        if (err != cudaSuccess) { fprintf(stderr, "event record: %s\n", cudaGetErrorString(err)); out.error = true; break; }

        if (launch_i >= 1) {                                  // check the previous launch, one behind
            const int prev = (int)((launch_i - 1) & 1);
            err = cudaEventSynchronize(ev[prev]);             // already complete while this kernel runs -> no GPU stall; also surfaces exec faults
            if (err != cudaSuccess) { fprintf(stderr, "kernel: %s\n", cudaGetErrorString(err)); out.error = true; break; }
            if (*h_found[prev]) stop = true;                  // a hit is set; stop issuing (device early-exits the remaining launches)
        }

        auto now = std::chrono::steady_clock::now();
        if (std::chrono::duration<double>(now - last_print).count() >= 0.25) {  // throttle TTY I/O off the launch seam
            printf("  ...%.1f%%\r", 100.0 * (double)(done + this_bases) / (double)n_base);
            fflush(stdout);
            last_print = now;
        }
    }

    // Drain any in-flight launches, then read the authoritative result exactly once.
    if (!out.error) {
        err = cudaDeviceSynchronize();
        if (err != cudaSuccess) { fprintf(stderr, "kernel: %s\n", cudaGetErrorString(err)); out.error = true; }
    }
    if (!out.error) {
        DevResult r;
        err = cudaMemcpyFromSymbol(&r, d_res, sizeof(r));
        if (err != cudaSuccess) { fprintf(stderr, "result readback: %s\n", cudaGetErrorString(err)); out.error = true; }
        else if (r.found) {
            out.found = true; out.index = r.index; out.kind = r.kind; out.pw_len = L;
            for (int i = 0; i < L; i++) out.pw[i] = r.pw[i];
        }
    }
    cleanup();
    return out;
}

// ---- throughput benchmark ----
// Runs the real crack_kernel over a synthetic, non-matching target so every candidate
// takes the full per-guess path (MD5 key1 + AES first block + early-skip, ~253/256), i.e.
// exactly the cost of an exhaustive search. Times ONLY the kernels via CUDA events (device
// init, table upload, and JIT are done in a warm-up launch and excluded). Returns GH/s, or
// a negative value on any CUDA error. The mask is fixed (L=8, 64-symbol set, n0=64) so runs
// are reproducible; throughput is mask-dependent, so report it alongside the number.
double cuda_benchmark(int device_id, uint64_t target_candidates)
{
    cudaError_t err = cudaSetDevice(device_id);
    if (err != cudaSuccess) { fprintf(stderr, "cudaSetDevice: %s\n", cudaGetErrorString(err)); return -1.0; }
    cudaDeviceProp prop;
    err = cudaGetDeviceProperties(&prop, device_id);
    if (err != cudaSuccess) { fprintf(stderr, "cudaGetDeviceProperties: %s\n", cudaGetErrorString(err)); return -1.0; }
    printf("device: %s  sm_%d%d  SMs=%d\n", prop.name, prop.major, prop.minor, prop.multiProcessorCount);
#ifdef MB_FIXED_LEN
    printf("config: MB_THREADS=%d  minBlocks=%d  FIXED pw_len=%d (compile-time)\n", MB_THREADS, MB_MINBLOCKS, MB_FIXED_LEN);
#else
    printf("config: MB_THREADS=%d  minBlocks=%d  pw_len=runtime\n", MB_THREADS, MB_MINBLOCKS);
#endif

    // synthetic mask: a 64-symbol charset at every position (n0 = 64). Length is the build's fixed
    // pw_len if set (so each mbcrack_lN benchmarks at its own length), else L=8.
    static const char CS64[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";
#ifdef MB_FIXED_LEN
    const int      L  = MB_FIXED_LEN;
#else
    const int      L  = 8;
#endif
    const uint32_t n0 = 64;
    std::vector<uint8_t> cs_data;
    uint32_t cs_off[MB_MAX_LEN], cs_len[MB_MAX_LEN];
    for (int i = 0; i < L; i++) {
        cs_off[i] = (uint32_t)cs_data.size();
        cs_len[i] = n0;
        for (uint32_t c = 0; c < n0; c++) cs_data.push_back((uint8_t)CS64[c]);
    }
    const uint32_t cs0_off = cs_off[0];

    // synthetic target: fixed byte patterns; will not validate, so no candidate "hits".
    uint8_t salt[8], data[32];
    for (int i = 0; i < 8;  i++) salt[i] = (uint8_t)(0x11 * i + 1);
    for (int i = 0; i < 32; i++) data[i] = (uint8_t)(7 * i + 3);

    upload_tables();
    cudaMemcpyToSymbol(c_salt, salt, 8);
    cudaMemcpyToSymbol(c_data, data, 32);
    cudaMemcpyToSymbol(c_cs_data, cs_data.data(), cs_data.size());
    cudaMemcpyToSymbol(c_cs_off, cs_off, sizeof(uint32_t) * L);
    cudaMemcpyToSymbol(c_cs_len, cs_len, sizeof(uint32_t) * L);
    cudaMemcpyToSymbol(c_pw_len, &L, sizeof(int));
    cudaMemcpyToSymbol(c_n0, &n0, sizeof(uint32_t));
    cudaMemcpyToSymbol(c_cs0_off, &cs0_off, sizeof(uint32_t));
    DevResult init; memset(&init, 0, sizeof(init));
    cudaMemcpyToSymbol(d_res, &init, sizeof(init));

    const int block = MB_THREADS;
    const int grid  = wave_aligned_grid(prop, block);           // same wave-aligned geometry as cuda_crack
    const uint64_t n_base = (target_candidates + n0 - 1) / n0;   // round up to whole bases
    const uint64_t BASE_CHUNK = 1ull << 22;

    // warm-up: context creation + JIT + table staging (excluded from the timed section).
    crack_kernel<<<grid, block>>>(0, std::min<uint64_t>(BASE_CHUNK, n_base));
    err = cudaDeviceSynchronize();
    if (err != cudaSuccess) { fprintf(stderr, "warm-up kernel: %s\n", cudaGetErrorString(err)); return -1.0; }
    cudaMemcpyToSymbol(d_res, &init, sizeof(init));             // re-arm (warm-up left it 0 anyway)

    cudaEvent_t ev0, ev1; cudaEventCreate(&ev0); cudaEventCreate(&ev1);
    cudaEventRecord(ev0);
    for (uint64_t done = 0; done < n_base; done += BASE_CHUNK)
        crack_kernel<<<grid, block>>>(done, std::min<uint64_t>(BASE_CHUNK, n_base - done));
    cudaEventRecord(ev1);
    err = cudaEventSynchronize(ev1);
    if (err != cudaSuccess) { fprintf(stderr, "benchmark kernel: %s\n", cudaGetErrorString(err)); return -1.0; }
    float ms = 0.f; cudaEventElapsedTime(&ms, ev0, ev1);
    cudaEventDestroy(ev0); cudaEventDestroy(ev1);
    err = cudaGetLastError();
    if (err != cudaSuccess) { fprintf(stderr, "benchmark launch: %s\n", cudaGetErrorString(err)); return -1.0; }

    const double cand = (double)n_base * (double)n0;
    const double secs = (double)ms / 1000.0;
    const double ghs  = cand / secs / 1e9;
    printf("benchmark: mask=%dx%u (n0=%u)  candidates=%.3e  kernel_time=%.4f s\n",
           L, n0, n0, cand, secs);
    printf("throughput: %.3f GH/s  (%.1f MH/s)\n", ghs, ghs * 1000.0);
    return ghs;
}

} // namespace mb
