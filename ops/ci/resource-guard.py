#!/usr/bin/env python3
"""Conservative admission policy for this shared production VPS."""
import os
import shutil
import sys

def evaluate(load, cpus, available, disk_free, disk_used_percent):
    reasons = []
    if load >= cpus:
        reasons.append("one-minute load at or above CPU capacity")
    if available < 4 * 1024**3:
        reasons.append("available RAM below 4 GiB")
    if disk_free < 40 * 1024**3 or disk_used_percent >= 85:
        reasons.append("storage reserve below policy")
    return reasons

def main():
    if sys.argv[1:] == ["--self-test"]:
        gib = 1024**3
        assert not evaluate(2, 4, 6*gib, 50*gib, 84)
        assert evaluate(11.67, 4, 6*gib, 50*gib, 84)
        assert evaluate(1, 4, 3*gib, 50*gib, 84)
        assert evaluate(1, 4, 6*gib, 39*gib, 80)
        assert evaluate(1, 4, 6*gib, 50*gib, 85)
        print("5 resource policy checks passed")
        return 0
    if sys.argv[1:]:
        return 2
    with open("/proc/meminfo", encoding="ascii") as stream:
        available = next(int(row.split()[1])*1024 for row in stream if row.startswith("MemAvailable:"))
    cpus = os.cpu_count() or 1
    load = os.getloadavg()[0]
    disk = shutil.disk_usage("/")
    used_percent = (disk.used*100 + disk.used + disk.free - 1)//(disk.used + disk.free)
    reasons = evaluate(load, cpus, available, disk.free, used_percent)
    print(f"CI admission: load={load:.2f}/{cpus}; available RAM={available/1024**3:.2f} GiB; disk free={disk.free/1024**3:.2f} GiB; disk used={used_percent}%")
    if reasons:
        print("DEFERRED: " + "; ".join(reasons))
        return 75
    print("ADMITTED")
    return 0

if __name__ == "__main__":
    sys.exit(main())
