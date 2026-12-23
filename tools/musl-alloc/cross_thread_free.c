/*
 * Holds the musl allocator of the toolchain that links the Rust executables to bounded memory when one thread frees what another
 * allocated, which every Tokio program does (`spawn_blocking`, tasks that move between workers). Run by `just musl-alloc-check`.
 *
 * zig 0.16.0 replaced musl's malloc with Zig's SmpAllocator, which keeps a freed block on the list of the thread that freed it, so
 * the allocating thread maps new pages for ever. Here at most QUEUE blocks (256 KiB) are live: the process ends above 100 MiB with
 * that allocator, and below 1 MiB with musl's own.
 */
#include <pthread.h>
#include <semaphore.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define QUEUE 64
#define BLOCK 4096
#define TOTAL 1000000L
#define LIMIT_KB (16L * 1024)

static void *queue[QUEUE];
static sem_t full, empty;

static void *consume(void *arg) {
    (void)arg;
    for (long i = 0; i < TOTAL; i++) {
        sem_wait(&full);
        free(queue[i % QUEUE]);
        sem_post(&empty);
    }
    return NULL;
}

static long rss_kb(void) {
    long size = 0, resident = -1;
    FILE *f = fopen("/proc/self/statm", "r");
    if (f == NULL) return -1;
    if (fscanf(f, "%ld %ld", &size, &resident) != 2) resident = -1;
    fclose(f);
    return resident < 0 ? -1 : resident * (sysconf(_SC_PAGESIZE) / 1024);
}

int main(void) {
    pthread_t consumer;
    if (sem_init(&full, 0, 0) || sem_init(&empty, 0, QUEUE) || pthread_create(&consumer, NULL, consume, NULL)) return 2;
    for (long i = 0; i < TOTAL; i++) {
        sem_wait(&empty);
        void *block = malloc(BLOCK);
        if (block == NULL) return 2;
        memset(block, 1, BLOCK);
        queue[i % QUEUE] = block;
        sem_post(&full);
    }
    pthread_join(consumer, NULL);
    long rss = rss_kb();
    printf("resident memory %ld KiB after %ld blocks freed by another thread (limit %ld KiB)\n", rss, TOTAL, LIMIT_KB);
    if (rss < 0) return 2;
    if (rss > LIMIT_KB) {
        fprintf(stderr, "this toolchain's musl malloc does not reuse what another thread freed: see the head of this file\n");
        return 1;
    }
    return 0;
}
