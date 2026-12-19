"""Stage a standalone Cadra runtime in a new, operator-owned directory."""
import argparse
import hashlib
import os
from pathlib import Path
import shutil


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--worker", type=Path, required=True)
    parser.add_argument("--destination", type=Path, required=True)
    args = parser.parse_args()
    worker = args.worker.resolve(strict=True)
    root = Path(__file__).resolve().parent
    dest = args.destination
    if not dest.is_absolute() or not worker.is_file():
        parser.error("absolute destination and built worker required")
    dest.mkdir(mode=0o700, exist_ok=False)
    for item, name in [(worker, "cadra.exe" if os.name == "nt" else "cadra"),
                       (root / "supervisor.py", "supervisor.py"),
                       (root.parent / "recorder/livekit_audio.py", "livekit_audio.py"),
                       (root.parent / "recorder/requirements-linux-x86_64-py312.txt",
                        "requirements-linux-x86_64-py312.txt")]:
        target = dest / name
        shutil.copy2(item, target)
        with target.open("rb") as f:
            print("DEPLOYED", name, hashlib.file_digest(f, "sha256").hexdigest())


if __name__ == "__main__":
    main()
