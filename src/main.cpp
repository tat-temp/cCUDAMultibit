// main.cpp — mbcrack CLI. MultiBit m22500 custom-charset brute-forcer.
//
// CPU build (works today, no CUDA):
//     g++ -O3 -std=c++17 -pthread src/main.cpp -o mbcrack
// GPU build (Phase 4+, needs CUDA >= 12.8 + sm_120):
//     nvcc -O3 -std=c++17 -DUSE_CUDA -arch=sm_120 src/main.cpp src/kernel.cu -o mbcrack
//
// Usage:
//     mbcrack <hash|hashfile> -a 3 <mask> [options]
//   options:
//     -1 <chars> .. -4 <chars>   define custom charsets ?1..?4
//     --skip N                    start index
//     --limit N                   number of candidates to try
//     -j N                        CPU threads (CPU backend only; default hw concurrency)
//     -d N                        CUDA device id (GPU backend)
//   benchmark (GPU build only):
//     mbcrack --benchmark [N] [-d dev]   synthetic throughput test over N guesses (default 2e9);
//                                        times only the kernel and prints GH/s. No hash/mask.
//   examples:
//     mbcrack '$multibit$1*e591...34de' -a 3 'hashca?l'
//     mbcrack wallet.hash -a 3 '?1?1?1?1?1?1?1' -1 abcdefghijklmnopqrstuvwxyz
#include <cstdio>
#include <cstring>
#include <cstdint>
#include <string>
#include <thread>
#include <atomic>
#include <vector>
#include <chrono>
#include <algorithm>
#include "pipeline_ref.h"
#include "mask.h"
#ifdef USE_CUDA
#include "cuda_backend.h"
#endif

using namespace mb;

static std::string load_hash(const std::string& arg) {
    // If it looks like a hash line, use it directly; else treat as a file path.
    // Uses C stdio (not std::ifstream) for portability — avoids a locale-init crash seen
    // with some MinGW/MSYS2 libstdc++ builds, and is fine everywhere else.
    if (arg.rfind("$multibit$", 0) == 0) return arg;
    FILE* f = fopen(arg.c_str(), "r");
    if (!f) throw std::runtime_error("cannot open hash file: " + arg);
    char buf[4096];
    char* got = fgets(buf, sizeof(buf), f);
    fclose(f);
    if (!got) throw std::runtime_error("hash file is empty: " + arg);
    std::string line(buf);
    while (!line.empty() && (line.back()=='\r'||line.back()=='\n'||line.back()==' ')) line.pop_back();
    return line;
}

// ---- CPU backend: multithreaded brute of [skip, skip+count) ----
struct CpuResult { std::atomic<bool> found{false}; std::atomic<uint64_t> index{0}; int kind{0}; };

static void cpu_worker(const Target* t, const Mask* m, uint64_t begin, uint64_t end,
                       CpuResult* res, std::atomic<uint64_t>* progress) {
    uint8_t pw[32];
    int len = m->length();
    for (uint64_t i = begin; i < end; i++) {
        if ((i & 0xffff) == 0) {
            if (res->found.load(std::memory_order_relaxed)) return;
            progress->fetch_add(0x10000, std::memory_order_relaxed);
        }
        m->index_to_password(i, pw);
        WalletKind k = try_password(*t, pw, len);
        if (k != WK_NONE) {
            bool expected = false;
            if (res->found.compare_exchange_strong(expected, true)) {
                res->index.store(i); res->kind = k;
            }
            return;
        }
    }
}

int main(int argc, char** argv) {
    try {
        // --benchmark [candidates] [-d dev]: synthetic GPU throughput test; no hash/mask needed.
        for (int i = 1; i < argc; i++) {
            if (std::string(argv[i]) != "--benchmark") continue;
#ifdef USE_CUDA
            uint64_t bench_count = 2000000000ull;   // ~2e9 guesses (override: --benchmark <N>)
            int dev = 0;
            for (int j = 1; j < argc; j++) {
                std::string a = argv[j];
                if (a == "-d" && j + 1 < argc) dev = atoi(argv[++j]);
                else if (a == "--benchmark" && j + 1 < argc) {
                    char* endp = nullptr;
                    unsigned long long v = strtoull(argv[j + 1], &endp, 10);
                    if (endp && *endp == '\0' && v > 0) { bench_count = v; j++; }
                }
            }
            double ghs = cuda_benchmark(dev, bench_count);
            return ghs >= 0.0 ? 0 : 3;
#else
            fprintf(stderr, "error: --benchmark requires the CUDA build (build with USE_CUDA / make)\n");
            return 2;
#endif
        }

        // --crack-bench [candidates] [-d dev]: time the REAL cuda_crack loop (sync/readback/print
        // and all) over a synthetic non-matching target. `found` stays 0, so the loop runs to
        // exhaustion -> this measures host-loop overhead against the kernel-only --benchmark ceiling.
        for (int i = 1; i < argc; i++) {
            if (std::string(argv[i]) != "--crack-bench") continue;
#ifdef USE_CUDA
            uint64_t bench_count = 100000000000ull;   // ~1e11 candidates (override: --crack-bench <N>)
            int dev = 0;
            for (int j = 1; j < argc; j++) {
                std::string a = argv[j];
                if (a == "-d" && j + 1 < argc) dev = atoi(argv[++j]);
                else if (a == "--crack-bench" && j + 1 < argc) {
                    char* endp = nullptr;
                    unsigned long long v = strtoull(argv[j + 1], &endp, 10);
                    if (endp && *endp == '\0' && v > 0) { bench_count = v; j++; }
                }
            }
            // synthetic non-matching target: same fixed patterns cuda_benchmark uses (kernel.cu).
            Target t;
            for (int k = 0; k < 8;  k++) t.salt[k] = (uint8_t)(0x11 * k + 1);
            for (int k = 0; k < 32; k++) t.data[k] = (uint8_t)(7 * k + 3);
            // synthetic mask: L positions of a 64-symbol charset (n0 = 64), matching the benchmark.
            // For a fixed-length build (mbcrack_l<N>), L must equal the baked length.
#ifdef MB_FIXED_LEN
            const int L = MB_FIXED_LEN;
#else
            const int L = 8;
#endif
            static const char CS64[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";
            Mask mask; mask.pos.assign(L, std::string(CS64, 64));

            printf("crack-bench: timing REAL cuda_crack over %llu non-matching candidates (L=%d, n0=64)\n",
                   (unsigned long long)bench_count, L);
            auto tb0 = std::chrono::steady_clock::now();
            CrackResult r = cuda_crack(t, mask, 0, bench_count, dev);
            auto tb1 = std::chrono::steady_clock::now();
            if (r.error) { fprintf(stderr, "crack-bench: cuda_crack did not complete (see message above)\n"); return 3; }
            double secs = std::chrono::duration<double>(tb1 - tb0).count();
            double ghs  = (double)bench_count / (secs > 0 ? secs : 1) / 1e9;
            printf("\ncrack-bench: elapsed=%.4f s  real throughput=%.3f GH/s  (%.1f MH/s)\n", secs, ghs, ghs * 1000.0);
            printf("  compare to the kernel-only ceiling: mbcrack --benchmark %llu -d %d\n",
                   (unsigned long long)bench_count, dev);
            return 0;
#else
            fprintf(stderr, "error: --crack-bench requires the CUDA build (build with USE_CUDA / make)\n");
            return 2;
#endif
        }

        if (argc < 4) { fprintf(stderr, "usage: mbcrack <hash|file> -a 3 <mask> [opts]  |  mbcrack --benchmark [N] [-d dev]  |  mbcrack --crack-bench [N] [-d dev]\n"); return 2; }

        std::string hash_arg = argv[1];
        std::string mask_str;
        Mask mask;
        uint64_t skip = 0, limit = 0; // limit 0 => whole keyspace
        int threads = (int)std::thread::hardware_concurrency(); if (threads <= 0) threads = 4;
        int device_id = 0;

        for (int i = 2; i < argc; i++) {
            std::string a = argv[i];
            auto need = [&](const char* what) -> std::string {
                if (i + 1 >= argc) throw std::runtime_error(std::string("missing value for ") + what);
                return argv[++i];
            };
            if (a == "-a")            { std::string mode = need("-a"); if (mode != "3") throw std::runtime_error("only -a 3 (mask) implemented"); }
            else if (a == "--skip")   skip = strtoull(need("--skip").c_str(), nullptr, 10);
            else if (a == "--limit")  limit = strtoull(need("--limit").c_str(), nullptr, 10);
            else if (a == "-j")       threads = atoi(need("-j").c_str());
            else if (a == "-d")       device_id = atoi(need("-d").c_str());
            else if (a.size()==2 && a[0]=='-' && a[1]>='1' && a[1]<='4') mask.add_custom(a[1], need(a.c_str()));
            else if (!a.empty() && a[0] != '-') mask_str = a;
            else throw std::runtime_error("unknown arg: " + a);
        }
        if (mask_str.empty()) throw std::runtime_error("no mask given");

        Target t = parse_hash(load_hash(hash_arg));
        mask.parse(mask_str);
#ifdef MB_FIXED_LEN
        // Fixed-length build (mbcrack_l<N>): the compile-time-baked pw length must match the mask.
        if (mask.length() != MB_FIXED_LEN) {
            fprintf(stderr, "error: this build (mbcrack_l%d) only supports mask length %d; the mask has length %d.\n"
                            "       Use the runtime 'mbcrack' or the matching 'mbcrack_l%d'.\n",
                    MB_FIXED_LEN, MB_FIXED_LEN, mask.length(), mask.length());
            return 2;
        }
#endif
        uint64_t N = mask.keyspace();
        uint64_t begin = skip;
        uint64_t end = (limit == 0) ? N : std::min<uint64_t>(N, skip + limit);
        if (begin >= end) { fprintf(stderr, "empty range\n"); return 2; }

        printf("target parsed. mask length=%d  keyspace=%llu  range=[%llu,%llu)\n",
               mask.length(), (unsigned long long)N, (unsigned long long)begin, (unsigned long long)end);

        auto t0 = std::chrono::steady_clock::now();

#ifdef USE_CUDA
        printf("backend: CUDA (device %d)\n", device_id);
        CrackResult r = cuda_crack(t, mask, begin, end - begin, device_id);
        if (r.error) {
            // A CUDA call failed: the keyspace was NOT fully searched, so we must not
            // report "exhausted, no match" (that would read as "password isn't in range").
            fprintf(stderr, "error: GPU backend did not complete the search (see message above); no verdict.\n");
            return 3;
        }
        bool found = r.found; uint64_t hit = r.index; int kind = r.kind;
#else
        printf("backend: CPU (%d threads)\n", threads);
        CpuResult res; std::atomic<uint64_t> progress{0};
        std::vector<std::thread> pool;
        uint64_t span = end - begin, chunk = (span + threads - 1) / threads;
        for (int ti = 0; ti < threads; ti++) {
            uint64_t b = begin + (uint64_t)ti * chunk;
            uint64_t e = std::min(end, b + chunk);
            if (b < e) pool.emplace_back(cpu_worker, &t, &mask, b, e, &res, &progress);
        }
        for (auto& th : pool) th.join();
        bool found = res.found; uint64_t hit = res.index; int kind = res.kind;
#endif
        auto t1 = std::chrono::steady_clock::now();
        double secs = std::chrono::duration<double>(t1 - t0).count();
        double rate = (double)(end - begin) / (secs > 0 ? secs : 1);

        if (found) {
            uint8_t pw[32]; mask.index_to_password(hit, pw);
            printf("\nCRACKED: index=%llu  password=\"%.*s\"  wallet=%s\n",
                   (unsigned long long)hit, mask.length(), (const char*)pw, wallet_name((WalletKind)kind));
        } else {
            printf("\nexhausted range, no match.\n");
        }
        printf("elapsed=%.2fs  ~%.2f Mcand/s\n", secs, rate / 1e6);
        return found ? 0 : 1;
    } catch (const std::exception& e) {
        fprintf(stderr, "error: %s\n", e.what());
        return 2;
    }
}
