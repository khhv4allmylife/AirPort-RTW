// Host test for src/kext/RTW88DMAIndex.hpp: random operations are checked
// against a simple reference model (std::map for live entries, counters for
// the pool). Build: g++ -std=c++14 -O1 -fsanitize=address,undefined
#include "../src/kext/RTW88DMAIndex.hpp"
#include <cassert>
#include <cstdio>
#include <cstdlib>
#include <map>
#include <vector>
using namespace RTW88DMA;

struct E { uint64_t phys; void *virt; E *next, *prev, *hnext; unsigned cls; size_t size; };

static unsigned long rng_state = 12345;
static unsigned rnd() { rng_state = rng_state * 6364136223846793005UL + 1442695040888963407UL; return unsigned(rng_state >> 33); }

int main()
{
    // Size classes.
    assert(classFor(1) == 1 && classFor(2048) == 1 && classFor(2049) == 2);
    assert(classFor(4096) == 2 && classFor(11478) == 3 && classFor(12288) == 3);
    assert(classFor(12289) == 0);

    Index<E> *ix = new Index<E>();
    std::map<uint64_t, E *> live;       // reference model
    std::vector<E *> idle[kClasses];    // reference pool
    std::vector<E *> owned;             // everything we allocated
    uint64_t nextPhys = 0x10000;

    for (int step = 0; step < 200000; ++step) {
        switch (rnd() % 4) {
        case 0: { // map: pool first, else new
            size_t sz = (rnd() % 3 == 0) ? 11478 : (rnd() % 2 ? 1500 : 3000);
            unsigned cls = classFor(sz);
            E *e = ix->poolGet(cls);
            if (e) {
                assert(!idle[cls - 1].empty() && e == idle[cls - 1].back());
                idle[cls - 1].pop_back();
                assert(e->cls == cls);
            } else {
                assert(cls == 0 || idle[cls - 1].empty());
                e = new E(); owned.push_back(e);
                e->phys = nextPhys; nextPhys += 0x4000 + 16 * (rnd() % 64);
                e->cls = cls;
            }
            e->size = sz; ix->insert(e); live[e->phys] = e;
            break; }
        case 1: case 2: { // unmap a random live entry
            if (live.empty()) break;
            auto it = live.begin(); std::advance(it, rnd() % live.size());
            E *e = it->second;
            assert(ix->findPhys(e->phys) == e);
            ix->remove(e); live.erase(it);
            assert(!ix->findPhys(e->phys));
            if (ix->poolPut(e)) idle[e->cls - 1].push_back(e);
            else assert(e->cls == 0 || ix->poolCount[e->cls - 1] >= kPoolCap);
            break; }
        case 3: { // lookups, including misses
            uint64_t miss = nextPhys + 0x100000 + rnd();
            assert(!ix->findPhys(miss));
            if (!live.empty()) {
                auto it = live.begin(); std::advance(it, rnd() % live.size());
                assert(ix->findPhys(it->first) == it->second);
                assert(ix->findVirt(it->second->virt) == it->second || it->second->virt == nullptr);
            }
            break; }
        }
        for (unsigned c = 0; c < kClasses; ++c) assert(ix->poolCount[c] == idle[c].size() && idle[c].size() <= kPoolCap);
    }

    // The list must hold exactly the live set, with consistent back links.
    size_t n = 0; E *prev = nullptr;
    for (E *e = ix->all; e; prev = e, e = e->next, ++n) { assert(e->prev == prev); assert(live.count(e->phys)); }
    assert(n == live.size());

    // Teardown drains.
    E *all = ix->drainAll(); size_t m = 0; for (E *e = all; e; e = e->next) ++m; assert(m == live.size());
    E *idl = ix->drainPool(); size_t k = 0; for (E *e = idl; e; e = e->next) ++k;
    size_t want = 0; for (auto &v : idle) want += v.size(); assert(k == want);
    for (unsigned i = 0; i < kHashBuckets; ++i) assert(!ix->hash[i]);
    assert(!ix->poolGet(1) && !ix->poolGet(2) && !ix->poolGet(3));

    for (E *e : owned) delete e;
    delete ix;
    puts("dma index: ok");
    return 0;
}
