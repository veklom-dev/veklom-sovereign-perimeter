/*
 * pku_vs_mprotect.c — Reproducible PKU (WRPKRU) vs mprotect() latency benchmark
 *
 * Compile on Linux x86_64:
 *   gcc -O2 -Wall -Wextra -o pku_vs_mprotect pku_vs_mprotect.c
 * Run:
 *   ./pku_vs_mprotect
 *
 * Measures:
 *   - /proc/cpuinfo canonical 'flags' inspection for exact 'pku' and 'ospke' tokens
 *   - mprotect() PROT_NONE <-> PROT_READ|PROT_WRITE latency (100,000 iterations)
 *   - Raw WRPKRU domain-switch latency when pku & ospke are exposed
 *   - Enforcement check: confirms read under locked pkey faults with SIGSEGV
 *   - On non-Linux hosts (e.g., Windows MinGW), exits 2 with EXTERNAL_GATE status
 */

#ifdef __linux__

#define _GNU_SOURCE
#include <errno.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#define ITERATIONS 100000
#define PAGE_BYTES 4096

static sigjmp_buf g_jmp;
static volatile sig_atomic_t g_faulted = 0;

static void segv_handler(int sig) {
    (void)sig;
    g_faulted = 1;
    siglongjmp(g_jmp, 1);
}

static inline uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static inline void wrpkru(uint32_t pkru) {
    __asm__ volatile(".byte 0x0f, 0x01, 0xef"
                     :
                     : "a"(pkru), "c"(0), "d"(0)
                     : "memory");
}

static inline uint32_t rdpkru(void) {
    uint32_t pkru;
    __asm__ volatile(".byte 0x0f, 0x01, 0xee"
                     : "=a"(pkru)
                     : "c"(0)
                     : "edx");
    return pkru;
}

static int cmp_u64(const void *a, const void *b) {
    uint64_t x = *(const uint64_t *)a;
    uint64_t y = *(const uint64_t *)b;
    return (x > y) - (x < y);
}

static void report_stats(const char *label, uint64_t *samples, size_t n) {
    qsort(samples, n, sizeof(uint64_t), cmp_u64);
    uint64_t p50 = samples[n / 2];
    uint64_t p99 = samples[(n * 99) / 100];
    uint64_t max = samples[n - 1];
    printf("%-16s p50: %6llu ns (%.3f us) | p99: %6llu ns (%.3f us) | max: %6llu ns\n",
           label,
           (unsigned long long)p50, (double)p50 / 1000.0,
           (unsigned long long)p99, (double)p99 / 1000.0,
           (unsigned long long)max);
}

/*
 * Inspect /proc/cpuinfo canonical 'flags' lines (never 'vmx flags' or 'bugs')
 * using getline() and exact whitespace-delimited token matching.
 */
static int detect_cpuinfo_pku(int *has_pku, int *has_ospke) {
    *has_pku = 0;
    *has_ospke = 0;

    FILE *fp = fopen("/proc/cpuinfo", "r");
    if (!fp) {
        return -1;
    }

    char *line = NULL;
    size_t cap = 0;
    while (getline(&line, &cap, fp) != -1) {
        if (strncmp(line, "flags", 5) != 0) {
            continue;
        }
        if (line[5] != ' ' && line[5] != '\t' && line[5] != ':') {
            continue;
        }
        char *colon = strchr(line + 5, ':');
        if (!colon) {
            continue;
        }
        char *saveptr = NULL;
        char *tok = strtok_r(colon + 1, " \t\r\n", &saveptr);
        while (tok != NULL) {
            if (strcmp(tok, "pku") == 0) {
                *has_pku = 1;
            } else if (strcmp(tok, "ospke") == 0) {
                *has_ospke = 1;
            }
            tok = strtok_r(NULL, " \t\r\n", &saveptr);
        }
    }

    free(line);
    fclose(fp);
    return 0;
}

#if defined(__GNUC__)
__attribute__((noinline))
#endif
static void run_pku_fault_probe(volatile uint8_t *page, uint32_t orig_pkru, uint32_t deny_mask) {
    g_faulted = 0;
    if (sigsetjmp(g_jmp, 1) == 0) {
        wrpkru(orig_pkru | deny_mask);
        volatile uint8_t x = page[0];
        (void)x;
    }
    wrpkru(orig_pkru);
}

int main(void) {
    int has_pku = 0;
    int has_ospke = 0;
    detect_cpuinfo_pku(&has_pku, &has_ospke);
    printf("CPUINFO_PKU_FLAGS: pku=%d ospke=%d\n", has_pku, has_ospke);

    uint8_t *page = mmap(NULL, PAGE_BYTES, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (page == MAP_FAILED) {
        perror("mmap");
        return 1;
    }
    page[0] = 0x42;

    uint64_t *samples = malloc(sizeof(uint64_t) * ITERATIONS);
    if (!samples) {
        perror("malloc");
        munmap(page, PAGE_BYTES);
        return 1;
    }

    /* 1. Benchmark mprotect() toggle (always measured as baseline) */
    for (size_t i = 0; i < ITERATIONS; i++) {
        uint64_t t0 = now_ns();
        if (mprotect(page, PAGE_BYTES, PROT_NONE) != 0) {
            perror("mprotect PROT_NONE");
            free(samples);
            munmap(page, PAGE_BYTES);
            return 1;
        }
        if (mprotect(page, PAGE_BYTES, PROT_READ | PROT_WRITE) != 0) {
            perror("mprotect PROT_RW");
            free(samples);
            munmap(page, PAGE_BYTES);
            return 1;
        }
        samples[i] = now_ns() - t0;
    }
    report_stats("mprotect(2x)", samples, ITERATIONS);

    /* 2. Gate WRPKRU cleanly when /proc/cpuinfo lacks pku or ospke */
    if (!(has_pku && has_ospke)) {
        printf("PKU_UNAVAILABLE: CPU/kernel masks pku or ospke in /proc/cpuinfo\n");
        printf("WRPKRU_STATUS: EXTERNAL_GATE (pku=%d ospke=%d)\n", has_pku, has_ospke);
        free(samples);
        munmap(page, PAGE_BYTES);
        return 2;
    }

    /* 3. Allocate hardware protection key on PKU-capable host */
    int pkey = pkey_alloc(0, 0);
    if (pkey < 0) {
        printf("WRPKRU_STATUS: FAILED (pkey_alloc errno=%d: %s)\n", errno, strerror(errno));
        free(samples);
        munmap(page, PAGE_BYTES);
        return 4;
    }

    if (pkey_mprotect(page, PAGE_BYTES, PROT_READ | PROT_WRITE, pkey) != 0) {
        perror("pkey_mprotect");
        pkey_free(pkey);
        free(samples);
        munmap(page, PAGE_BYTES);
        return 1;
    }

    uint32_t orig_pkru = rdpkru();
    uint32_t deny_mask = (3u << (2 * pkey)); /* AD=1, WD=1 */

    /* 4. Benchmark WRPKRU toggle */
    for (size_t i = 0; i < ITERATIONS; i++) {
        uint64_t t0 = now_ns();
        wrpkru(orig_pkru | deny_mask);
        wrpkru(orig_pkru);
        samples[i] = now_ns() - t0;
    }
    report_stats("WRPKRU(2x)", samples, ITERATIONS);

    /* 5. Boundary enforcement check (must SIGSEGV when locked) */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = segv_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGSEGV, &sa, NULL);

    run_pku_fault_probe(page, orig_pkru, deny_mask);

    printf("PKU_ENFORCEMENT: %s (faulted=%d)\n",
           g_faulted ? "PASS_BLOCKED_WITH_SIGSEGV" : "FAIL_BYPASS_DETECTED",
           (int)g_faulted);
    printf("WRPKRU_STATUS: %s\n", g_faulted ? "VERIFIED" : "FAILED");

    pkey_free(pkey);
    free(samples);
    munmap(page, PAGE_BYTES);
    return g_faulted ? 0 : 3;
}

#else

#include <stdio.h>

int main(void) {
    printf("PLATFORM_UNSUPPORTED: Linux x86_64 required for mprotect/WRPKRU\n");
    printf("WRPKRU_STATUS: EXTERNAL_GATE\n");
    return 2;
}

#endif
