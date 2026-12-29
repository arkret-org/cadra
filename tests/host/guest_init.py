"""PID 1 for the disposable Cadra power-loss test VM only."""
import ctypes
import errno
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading
import tty
from urllib.parse import urlsplit

lib = ctypes.CDLL(None)
uid = 61125


def relay(source, target):
    try:
        while data := source.recv(65536):
            target.sendall(data)
    finally:
        try:
            target.shutdown(socket.SHUT_WR)
        except OSError as error:
            if error.errno != errno.ENOTCONN:
                raise


def forward(listener, port):
    while True:
        incoming, _ = listener.accept()
        remote = socket.create_connection(("10.0.2.100", port))
        for pair in ((remote, incoming), (incoming, remote)):
            threading.Thread(target=relay, args=pair, daemon=True).start()


def main():
    if os.getpid() != 1:
        raise RuntimeError("guest only")
    for fs in (b"proc", b"sysfs", b"tmpfs"):
        path = {b"proc": b"/proc", b"sysfs": b"/sys", b"tmpfs": b"/run"}[fs]
        if lib.mount(fs, path, fs, 0, None):
            raise RuntimeError("mount")
    fd = os.open("/dev/ttyS1", os.O_RDWR | os.O_NOCTTY)
    tty.setraw(fd)
    # Keep stderr on ttyS0. Diagnostic writes must never split a control frame.
    for dst in (0, 1):
        os.dup2(fd, dst)
    print("BOOT=" + Path("/proc/sys/kernel/random/boot_id").read_text().strip(), flush=True)
    with os.fdopen(os.dup(0), "rb", buffering=0) as control:
        action, env, expect = json.loads(control.readline(16384))
    port = urlsplit(env["CADRA_STATION"]).port
    for args in (["link", "set", "lo", "up"], ["link", "set", "eth0", "up"],
                 ["addr", "add", "10.0.2.15/24", "dev", "eth0"]):
        subprocess.run(["/ip", *args], check=True)
    listener = socket.socket()
    listener.bind(("127.0.0.1", port))
    listener.listen()
    threading.Thread(target=forward, args=(listener, port), daemon=True).start()
    os.umask(0o077)
    job = Path("/job")
    if not job.exists():
        job.mkdir()
        Path("/dedup").mkdir()
        os.chown("/dedup", uid, uid)
        os.chown(job, uid, uid)
        Path("/seed").write_bytes(os.urandom(32))
        os.sync()
    if expect:
        if (job / "intent").read_text() != expect:
            raise RuntimeError("intent mismatch")
        if action == "start" and [p.name for p in (job / "outbox").iterdir()] != [expect + ".intent"]:
            raise RuntimeError("unexpected pre-sign state")
    env.update(CADRA_JOB=str(job), CADRA_DEDUP_DIR="/dedup", CADRA_TRUST_ROOT="/ca.pem")
    if action == "start":
        credential = Path("/run/cadra.seed")
        credential.write_bytes(Path("/seed").read_bytes())
        credential.chmod(0o400)
        os.chown(credential, uid, uid)
        env["CREDENTIALS_DIRECTORY"] = "/run"
    if lib.prctl(38, 1, 0, 0, 0):
        raise RuntimeError("privileges")
    result = subprocess.run(["/usr/bin/python3", "-I", "-B", "/guest_init.py", "service"],
                            user=uid, group=uid, extra_groups=(), env=env)
    os.sync()
    print("EXIT=" + str(result.returncode), flush=True)


if __name__ == "__main__":
    if sys.argv[1:] == ["service"]:
        if os.getuid() != uid or os.access("/seed", os.R_OK):
            raise RuntimeError("credential boundary")
        if "CREDENTIALS_DIRECTORY" in os.environ:
            print("CADRA_SERVICE_UID=" + str(os.getuid()), flush=True)
        os.execv("/usr/bin/python3", ["python3", "-I", "-B", "/supervisor.py"])
    if os.getpid() != 1:
        sys.exit("guest only")
    try:
        main()
    except Exception as error:
        print("GUEST_ERROR=" + type(error).__name__, flush=True)
    finally:
        os.sync()
        lib.reboot(0x4321fedc)
