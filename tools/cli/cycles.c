/*
* Copyright (c) 2017-2026 PQMagic Dev Team
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
* http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*/

#if defined(__linux__) && !defined(_GNU_SOURCE)
#define _GNU_SOURCE
#endif
#include "cli.h"

#if defined(__i386__) || defined(__x86_64__) || defined(_M_IX86) || defined(_M_X64)

#ifdef _MSC_VER
#include <intrin.h>
#include <emmintrin.h>
#endif

const char cli_cycle_source[] = "TSC";

int cli_read_cycles(uint64_t *cycles)
{
    /* TSC ticks are reference cycles, independent of the current turbo frequency.
     * Fence both sides so the measured work cannot move across the read. */
#ifdef _MSC_VER
    _ReadWriteBarrier();
    _mm_lfence();
    *cycles = __rdtsc();
    _mm_lfence();
    _ReadWriteBarrier();
#else
    uint32_t low, high;
    __asm__ volatile("lfence; rdtsc; lfence" : "=a"(low), "=d"(high) :: "memory");
    *cycles = ((uint64_t)high << 32) | low;
#endif
    return 1;
}

#elif defined(__APPLE__)

#include <libproc.h>
#include <sys/resource.h>
#include <unistd.h>

const char cli_cycle_source[] = "PMU";

int cli_read_cycles(uint64_t *cycles)
{
    /* Use the kernel's accumulated process cycles: raw per-core PMCs may be
     * unavailable to userspace, and cannot follow a thread migrating cores. */
#ifdef RUSAGE_INFO_V4
    struct rusage_info_v4 usage = {0};
    if (proc_pid_rusage(getpid(), RUSAGE_INFO_V4, (rusage_info_t *)&usage) != 0) return 0;
    *cycles = usage.ri_cycles;
    return 1;
#else
    (void)cycles;
    return 0;
#endif
}

#elif defined(__linux__)

#include <linux/perf_event.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <unistd.h>

const char cli_cycle_source[] = "perf";
static int cycle_fd = -1;
static int initialized;

static void close_counter(void)
{
    if (cycle_fd >= 0) close(cycle_fd);
    cycle_fd = -1;
}

int cli_read_cycles(uint64_t *cycles)
{
    if (!initialized) {
        struct perf_event_attr event = {0};
        initialized = 1;
        event.type = PERF_TYPE_HARDWARE;
        event.size = sizeof(event);
        event.config = PERF_COUNT_HW_CPU_CYCLES;
        event.exclude_kernel = 1;
        event.exclude_hv = 1;
        /* A pinned counter reports failure instead of silently multiplexing. */
        event.pinned = 1;
        cycle_fd = (int)syscall(SYS_perf_event_open, &event, 0, -1, -1, PERF_FLAG_FD_CLOEXEC);
        if (cycle_fd >= 0 && atexit(close_counter) != 0) close_counter();
    }
    return cycle_fd >= 0 && read(cycle_fd, cycles, sizeof(*cycles)) == (ssize_t)sizeof(*cycles);
}

#else

const char cli_cycle_source[] = "unavailable";

int cli_read_cycles(uint64_t *cycles)
{
    (void)cycles;
    return 0;
}

#endif
