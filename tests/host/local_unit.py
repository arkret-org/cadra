"""Local Linux acceptance only. Stage a single Cadra job as a transient dynamic user."""
import argparse
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import sys
import time


def require(value):
    if not value:
        raise RuntimeError("invalid local service boundary")


def systemctl(*args):
    return subprocess.run(["systemctl", *args], stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=15)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["stage", "start", "crash", "restore", "clear"])
    parser.add_argument("job")
    parser.add_argument("args", nargs="*")
    options = parser.parse_args()
    require(os.geteuid() == 0 and re.fullmatch("[a-f0-9]{20}", options.job))
    unit = "cadra-" + options.job
    package = Path("/run") / (unit + "-bin")
    link = Path("/run") / unit
    state = Path("/run/private") / unit
    dedup = state.with_name(unit + "-dedup")
    require(not link.is_symlink() or link.resolve(strict=False) == state)
    require(not package.is_symlink() and not state.is_symlink())
    if options.action == "stage":
        worker, ca = map(Path, options.args)
        require(not state.exists() and worker.is_file() and ca.is_file())
        require(subprocess.check_output(["findmnt", "-no", "FSTYPE", "/run"]).strip() == b"tmpfs")
        package.mkdir(mode=0o755)
        package.chmod(0o755)
        os.umask(0o077)
        (package / "seed").write_bytes(secrets.token_bytes(32))
        for src, name, mode in [(worker, "cadra", 0o755),
                                (Path(__file__).resolve().parents[2] / "deploy/supervisor.py", "supervisor.py", 0o644),
                                (ca, "ca.pem", 0o644)]:
            shutil.copyfile(src, package / name)
            (package / name).chmod(mode)
        return
    if options.action == "clear" and not package.exists():
        require(not state.exists())
        return
    require(package.is_dir() and package.stat().st_uid == 0)
    if options.action == "crash":
        systemctl("kill", "--signal=KILL", unit).check_returncode()
        for _ in range(100):
            if systemctl("is-active", unit).returncode:
                break
            time.sleep(.05)
        intent, = options.args
        require(re.fullmatch("[a-f0-9]{64}", intent))
        ledger = state / "intent"
        outbox = state / "outbox"
        require(not ledger.is_symlink() and not outbox.is_symlink())
        require(ledger.read_text("ascii") == intent)
        require([entry.name for entry in outbox.iterdir()] == [intent + ".intent"])
        print("CADRA_CRASHED_PENDING", flush=True)
        return
    if options.action == "clear":
        if systemctl("is-active", unit).returncode == 0:
            systemctl("stop", unit).check_returncode()
        require(systemctl("is-active", unit).returncode in (3, 4))
        if state.exists():
            shutil.rmtree(state)
        if dedup.exists():
            shutil.rmtree(dedup)
        if link.is_symlink():
            link.unlink()
        dedup_link = link.with_name(unit + "-dedup")
        if dedup_link.is_symlink():
            dedup_link.unlink()
        shutil.rmtree(package)
        return
    keys = ["CADRA_STATION", "CADRA_DESTINATION", "CADRA_DOMAIN", "CADRA_SIGNING_METHOD", "CADRA_FOCUS"]
    env = dict(zip(keys, options.args, strict=True))
    require(re.fullmatch(r"https://127\.0\.0\.1:[0-9]{1,5}/?", env["CADRA_STATION"]))
    env.update(CADRA_JOB=str(state), CADRA_DEDUP_DIR=str(dedup), CADRA_TRUST_ROOT=str(package / "ca.pem"))
    properties = [
        "DynamicUser=yes", "User=" + unit, "RuntimeDirectory=" + unit + " " + unit + "-dedup",
        "RuntimeDirectoryMode=0700", "RuntimeDirectoryPreserve=yes",
        "ProtectSystem=strict", "ProtectHome=yes", "PrivateTmp=yes", "PrivateDevices=yes",
        "NoNewPrivileges=yes", "LimitCORE=0", "UMask=0077", "CapabilityBoundingSet=",
        "InaccessiblePaths=-/mnt -/media", "RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX",
        "RuntimeMaxSec=180", "KillMode=control-group",
    ]
    if options.action == "start":
        properties.append("LoadCredential=cadra.seed:" + str(package / "seed"))
    else:
        require((state / "intent").is_file())
    # Only systemd opens the root-only seed. The service sees its own read-only copy.
    check = """import os,sys
assert os.geteuid() != 0 and os.geteuid() == os.stat(os.environ['CADRA_JOB']).st_uid
assert not os.access(sys.argv[1] + '/seed', os.R_OK)
assert not any(os.access(root, os.R_OK) for root in ('/mnt', '/media'))
if sys.argv[2] == 'start':
    print('CADRA_SERVICE_UID=' + str(os.geteuid()), flush=True)
os.execv('/usr/bin/python3', ['python3','-I','-B',sys.argv[1] + '/supervisor.py'])
"""
    command = ["systemd-run", "--unit=" + unit, "--quiet", "--pipe", "--collect", "--wait"]
    command += ["--property=" + p for p in properties]
    command += ["--setenv=" + k + "=" + v for k, v in env.items()]
    command += ["/usr/bin/python3", "-I", "-B", "-c", check, str(package), options.action]
    os.execvp(command[0], command)


if __name__ == "__main__":
    main()
