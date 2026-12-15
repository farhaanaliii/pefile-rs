import statistics
import sys
import time
from pathlib import Path

import pefile
import pefile_rs


def timed(fn):
    start = time.perf_counter()
    fn()
    return (time.perf_counter() - start) * 1000


def bench_pair(op, rounds=15):
    op(pefile)
    op(pefile_rs)
    up_times = []
    rs_times = []

    for _ in range(rounds):
        up_times.append(timed(lambda: op(pefile)))
        rs_times.append(timed(lambda: op(pefile_rs)))

    return statistics.median(up_times), statistics.median(rs_times)


def main():
    paths = [Path(p) for p in sys.argv[1:]]

    if not paths:
        raise SystemExit("usage: bench.py <pe-file> [more pe files]")

    print(f"upstream pefile {pefile.__version__} vs pefile-rs {pefile_rs.__version__}")

    for path in paths:
        data = path.read_bytes()
        print(f"\n{path.name} ({len(data) / 1024:.0f} KiB)")

        ops = [
            ("full parse", lambda m: m.PE(data=data)),
            ("parse + imphash", lambda m: m.PE(data=data).get_imphash()),
            ("parse + dump_info", lambda m: m.PE(data=data).dump_info()),
        ]

        for label, op in ops:
            up, rs = bench_pair(op)
            print(f"{label:20s} upstream {up:8.2f} ms  pefile-rs {rs:8.2f} ms  {up / rs:5.2f}x")


if __name__ == "__main__":
    main()
