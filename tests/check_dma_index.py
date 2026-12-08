#!/usr/bin/env python3
"""Build and run the host test for the DMA bookkeeping, and guard the driver
wiring so the per-packet linear scans do not creep back in."""
import pathlib, re, shutil, subprocess, sys, tempfile

root = pathlib.Path(__file__).resolve().parent.parent
cxx = shutil.which("c++") or shutil.which("g++") or shutil.which("clang++")
if not cxx:
    sys.exit("no host C++ compiler found")
with tempfile.TemporaryDirectory() as d:
    exe = pathlib.Path(d) / "dma_index_test"
    subprocess.run([cxx, "-std=c++14", "-O1", "-g", "-fsanitize=address,undefined",
                    str(root / "tests/dma_index_test.cpp"), "-o", str(exe)], check=True)
    subprocess.run([str(exe)], check=True)

cpp = (root / "src/kext/AirPortRTW.cpp").read_text()
hwops = (root / "src/kext/RTW88HwOps.cpp").read_text()
assert "_dmaList" not in cpp, "AirPortRTW must use the hashed DMA index"
assert "e = e->next" not in cpp[cpp.index("::allocBounce"):cpp.index("::releaseDMAEntries")], \
    "per-packet DMA lookups must not walk a list"
assert "allocBounce(size, &phys, ptr)" in hwops, "dma_map_single must use the pooled bounce path"
print("dma wiring: ok")
