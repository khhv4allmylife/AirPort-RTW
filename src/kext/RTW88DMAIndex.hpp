/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
#pragma once
/*
 * Bookkeeping for the DMA bounce buffers used by dma_map_single() and friends.
 *
 * Before this existed, every mapped packet allocated a new physically
 * contiguous IOBufferMemoryDescriptor, and every sync/unmap searched a
 * singly linked list of all live buffers (the RX ring alone keeps ~512 of
 * them) while holding a spinlock. That cost grows with packet rate, so the
 * data path falls behind under load and latency climbs.
 *
 * This header holds the lookup structures only. It has no IOKit dependency
 * and does no locking: the caller serialises every call with its DMA lock.
 *
 *   - live entries sit on a doubly linked list (O(1) removal) and in a hash
 *     table keyed by physical address (O(1) lookup);
 *   - released bounce buffers of a poolable size class go onto a per-class
 *     free list and are reused, so steady-state traffic allocates nothing.
 */
#include <stdint.h>
#include <stddef.h>

namespace RTW88DMA {

/* Size classes cover TX frames (~2 KB) and the RX buffer (11478 bytes). */
constexpr unsigned kClasses = 3;
constexpr size_t kClassBytes[kClasses] = { 2048, 4096, 12288 };
/* Upper bound on idle buffers kept per class (12 KB class: ~1.5 MB). */
constexpr unsigned kPoolCap = 128;
constexpr unsigned kHashBuckets = 1024; /* power of two */

/* 0 means "not poolable"; otherwise 1 + class index. */
inline unsigned classFor(size_t size)
{
    for (unsigned i = 0; i < kClasses; ++i)
        if (size <= kClassBytes[i]) return i + 1;
    return 0;
}

inline unsigned hashPhys(uint64_t phys)
{
    /* Buffers are at least 16-byte aligned, so drop the low bits first. */
    return unsigned(((phys >> 4) * 0x9E3779B97F4A7C15ULL) >> 54) & (kHashBuckets - 1);
}

/* Entry must provide: uint64-convertible `phys`, void* `virt`,
 * Entry *next, *prev, *hnext, and unsigned `cls`. */
template <class Entry>
struct Index {
    Entry *all = nullptr;                      /* every live entry */
    Entry *hash[kHashBuckets] = {};            /* live entries by phys */
    Entry *pool[kClasses] = {};                /* idle poolable entries */
    unsigned poolCount[kClasses] = {};

    void insert(Entry *e)
    {
        e->prev = nullptr;
        e->next = all;
        if (all) all->prev = e;
        all = e;
        const unsigned b = hashPhys(uint64_t(e->phys));
        e->hnext = hash[b];
        hash[b] = e;
    }

    /* Detach a live entry from the list and the hash. */
    void remove(Entry *e)
    {
        if (e->prev) e->prev->next = e->next; else all = e->next;
        if (e->next) e->next->prev = e->prev;
        e->next = e->prev = nullptr;
        Entry **pp = &hash[hashPhys(uint64_t(e->phys))];
        while (*pp && *pp != e) pp = &(*pp)->hnext;
        if (*pp) *pp = e->hnext;
        e->hnext = nullptr;
    }

    Entry *findPhys(uint64_t phys) const
    {
        for (Entry *e = hash[hashPhys(phys)]; e; e = e->hnext)
            if (uint64_t(e->phys) == phys) return e;
        return nullptr;
    }

    /* Rare (ring teardown): linear is fine. */
    Entry *findVirt(const void *virt) const
    {
        for (Entry *e = all; e; e = e->next)
            if (e->virt == virt) return e;
        return nullptr;
    }

    /* Try to keep a detached entry for reuse. False: caller must free it. */
    bool poolPut(Entry *e)
    {
        if (!e->cls || e->cls > kClasses) return false;
        const unsigned c = e->cls - 1;
        if (poolCount[c] >= kPoolCap) return false;
        e->next = pool[c];
        pool[c] = e;
        ++poolCount[c];
        return true;
    }

    Entry *poolGet(unsigned cls)
    {
        if (!cls || cls > kClasses) return nullptr;
        const unsigned c = cls - 1;
        Entry *e = pool[c];
        if (!e) return nullptr;
        pool[c] = e->next;
        e->next = nullptr;
        --poolCount[c];
        return e;
    }

    /* Detach every idle pooled entry (teardown) and return them as a list. */
    Entry *drainPool()
    {
        Entry *head = nullptr;
        for (unsigned c = 0; c < kClasses; ++c) {
            while (Entry *e = pool[c]) {
                pool[c] = e->next;
                e->next = head;
                head = e;
            }
            poolCount[c] = 0;
        }
        return head;
    }

    /* Detach every live entry (teardown) and return them as a list. */
    Entry *drainAll()
    {
        Entry *head = all;
        all = nullptr;
        for (unsigned i = 0; i < kHashBuckets; ++i) hash[i] = nullptr;
        return head;
    }
};

} // namespace RTW88DMA
