"""Run isolated spool measurements, JSON Lines on stdout. No production keys."""
import argparse
import ctypes
import json
import os
from pathlib import Path
import subprocess
import sys


def peak(child):
    if os.name == "nt":
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [("size", wintypes.DWORD), ("faults", wintypes.DWORD),
                        ("peak", ctypes.c_size_t), ("rest", ctypes.c_size_t * 7)]

        info = Counters()
        info.size = ctypes.sizeof(info)
        child.wait()
        if not ctypes.windll.psapi.GetProcessMemoryInfo(
                wintypes.HANDLE(int(child._handle)), ctypes.byref(info), info.size):
            raise ctypes.WinError()
        return info.peak
    _, status, usage = os.wait4(child.pid, 0)
    child.returncode = os.waitstatus_to_exitcode(status)
    return usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repeat", type=int, default=3)
    parser.add_argument("--jobs", type=int, choices=range(2, 17), default=4)
    args = parser.parse_args()
    if args.repeat < 1:
        parser.error("repeat must be positive")
    root = Path(__file__).resolve().parents[1]
    target = Path(json.loads(subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1"], cwd=root))["target_directory"])
    records = subprocess.check_output(
        ["cargo", "build", "--locked", "--example", "measure_spool", "--message-format=json"],
        cwd=root)
    binary, = [Path(row["executable"]).resolve(strict=True)
               for row in map(json.loads, records.splitlines()) if row.get("executable")
               and row["target"]["name"] == "measure_spool"]
    if not binary.is_relative_to(target.resolve()):
        raise ValueError("unexpected build output")
    for run in range(args.repeat):
        for jobs in (1, args.jobs):
            for size in (1, 16):
                with subprocess.Popen([binary, str(size), str(jobs)], stdout=subprocess.PIPE) as child:
                    report = child.stdout.read()
                    rss = peak(child)
                if child.returncode:
                    raise RuntimeError("measurement failed")
                print(json.dumps(dict(json.loads(report), run=run, peak_rss_bytes=rss,
                                      profile="dev", platform=sys.platform)), flush=True)


if __name__ == "__main__":
    main()
