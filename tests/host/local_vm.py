"""Local WSL/KVM-only Cadra power-loss test. Each launch boots its own Linux kernel."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import socket
import subprocess
import sys
import threading
from urllib.parse import urlsplit
import uuid

from_here = Path(__file__).resolve().parent


def kernel_image():
    configured = Path("/etc/cotest/cadra-kernel")
    if configured.is_file():
        return configured.resolve(strict=True)
    return (Path("/boot") / ("vmlinuz-" + os.uname().release)).resolve(strict=True)


def require(value):
    if not value:
        raise RuntimeError("invalid VM boundary")


def stage(root, worker, ca):
    root.mkdir(mode=0o700)
    tree = root / "root"
    for sub in ("dev", "proc", "sys", "run", "usr/lib", "usr/bin", "etc"):
        (tree / sub).mkdir(parents=True)
    python = Path("/usr/bin/python3").resolve()
    std = Path("/usr/lib") / python.name
    shutil.copytree(std, tree / "usr/lib" / python.name, ignore=shutil.ignore_patterns("__pycache__", "test"))
    for src, dst in [(python, "usr/bin/python3"), ("/usr/sbin/ip", "ip"), (worker, "cadra"),
                     (ca, "ca.pem"), (from_here / "guest_init.py", "guest_init.py"),
                     (from_here.parents[1] / "deploy/supervisor.py", "supervisor.py")]:
        shutil.copyfile(src, tree / dst)
        (tree / dst).chmod(0o755)
    # Inspect only the distro's trusted programs. Never run ldd on the test worker.
    for path in [python, Path("/usr/sbin/ip"), *std.glob("lib-dynload/*.so")]:
        deps = subprocess.check_output(["ldd", path], text=True)
        for name in re.findall(r"(/\S+) \(", deps):
            dst = tree / name.lstrip("/")
            dst.parent.mkdir(parents=True, exist_ok=True)
            if not dst.exists():
                shutil.copyfile(name, dst)
                dst.chmod(0o755)
    shutil.copyfile("/lib/x86_64-linux-gnu/libgcc_s.so.1", tree / "lib/x86_64-linux-gnu/libgcc_s.so.1")
    (tree / "etc/passwd").write_text("root:x:0:0::/:/bin/false\ncadra:x:61125:61125::/job:/bin/false\n")
    (tree / "init").write_text("#!/usr/bin/python3 -I\n" + (tree / "guest_init.py").read_text())
    (tree / "init").chmod(0o755)
    tree.chmod(0o755)
    subprocess.run(["mkfs.ext4", "-q", "-F", "-d", tree, root / "disk", "384M"], check=True)
    shutil.rmtree(tree)


def poweroff(root):
    with socket.socket(socket.AF_UNIX) as control:
        control.settimeout(5)
        control.connect(str(root / "qmp"))
        stream = control.makefile("rb")
        require("QMP" in json.loads(stream.readline()))
        for command in ("qmp_capabilities", "quit"):
            control.sendall(json.dumps({"execute": command}).encode() + b"\n")
            while "event" in (result := json.loads(stream.readline())):
                pass
            require("return" in result)


def boot(root, action, args, audit=False):
    ready = None
    env = dict(zip(("CADRA_STATION", "CADRA_DESTINATION", "CADRA_DOMAIN", "CADRA_SIGNING_METHOD", "CADRA_FOCUS"),
                   args, strict=True))
    require(re.fullmatch(r"https://127\.0\.0\.1:\d{1,5}/?", args[0]))
    port = urlsplit(args[0]).port
    ledger = root / "pending"
    expected = ledger.read_text() if ledger.exists() else None
    (root / "qmp").unlink(missing_ok=True)
    command = ["qemu-system-x86_64", "-nodefaults", "-no-reboot", "-display", "none",
               "-accel", "kvm", "-cpu", "host", "-m", "512M", "-smp", "2",
               "-kernel", str(kernel_image()),
               "-drive", f"file={root}/disk,format=raw,if=ide,cache=writethrough",
               "-qmp", f"unix:{root}/qmp,server=on,wait=off",
               "-serial", f"file:{root}/kernel.log", "-serial", "stdio",
               "-nic", f"user,model=virtio-net-pci,restrict=on,guestfwd=tcp:10.0.2.100:{port}-cmd:/usr/bin/nc 127.0.0.1 {port}",
               "-append", "root=/dev/sda rw console=ttyS0 init=/init panic=1 loglevel=4",
               "-runas", "nobody"]
    if audit:
        command[command.index("-nic")+1] = "user,model=virtio-net-pci,restrict=on"
        command.insert(1, "-snapshot")
    with subprocess.Popen(command, stdin=-1, stdout=-1) as vm:
        try:
            def relay():
                try:
                    while data := os.read(0, 4096):
                        vm.stdin.write(data)
                        vm.stdin.flush()
                except OSError:
                    pass
            line = vm.stdout.readline()
            require(line.startswith(b"BOOT="))
            boot_id = str(uuid.UUID(line[5:].decode().strip()))
            (root / boot_id).touch(exist_ok=False)
            print("CADRA_GUEST_BOOT=" + boot_id, file=sys.stderr, flush=True)
            vm.stdin.write(json.dumps([action, env, expected]).encode() + b"\n")
            vm.stdin.flush()
            if action == "start":
                threading.Thread(target=relay, daemon=True).start()
            for line in vm.stdout:
                if line.startswith(b"EXIT="):
                    require(line.strip() == b"EXIT=0")
                    if audit:
                        require(ready)
                        return ready, boot_id
                    return
                if line.startswith(b"GUEST_ERROR="):
                    raise RuntimeError(line.decode().strip())
                if not line.startswith(b"CADRA_"):
                    sys.stderr.buffer.write(line)
                    sys.stderr.buffer.flush()
                    continue
                if action == "restore":
                    require(line.startswith(b"CADRA_READY=") and ready is None)
                    ready = hashlib.sha256(line.rstrip(b"\r\n").split(b"=", 1)[1]).hexdigest()
                    if audit:
                        continue
                    original = root / "original"
                    if original.exists():
                        require(original.read_text() == ready)
                    else:
                        original.write_text(ready)
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
            raise SystemExit(1)
        finally:
            if vm.poll() is None:
                vm.terminate()
                vm.wait(timeout=10)


def host_checkpoint(root, action, job, windows_boot):
    # Only the root-owned WSL filesystem retains the private guest disk.
    # Never export signed payloads or service credentials to the host logs.
    require(re.fullmatch(r"[0-9]{18}", windows_boot))
    archive = Path("/var/lib") / ("cadra-checkpoint-" + job)
    require(not archive.is_symlink())
    if action == "checkpoint":
        require(not archive.exists() and (root / "pending").is_file())
        require(len(list(root.glob("????????-????-????-????-????????????"))) >= 4)
        archive.mkdir(mode=0o700)
        for name in ("disk", "pending", "original"):
            shutil.copyfile(root / name, archive / name)
    require(archive.stat().st_uid == 0 and not archive.stat().st_mode & 0o077)
    guard = (archive / "lock").open("a+b")
    fcntl.flock(guard, fcntl.LOCK_EX | fcntl.LOCK_NB)
    record = archive / "checkpoint.json"
    with (archive / "disk").open("rb") as disk:
        digest = hashlib.file_digest(disk, "sha256").hexdigest()
    if action != "checkpoint":
        before = json.loads(record.read_bytes())
        require(before["disk"] == digest)
        if action == "resume-host":
            require(int(windows_boot) > int(before["windows_boot"]))
        elif action == "discard-host":
            require((archive / "verified.json").is_file())
            shutil.rmtree(archive)
            return
    args = ["https://127.0.0.1:443", "", "", "", ""]
    ready, guest = boot(archive, "restore", args, audit=True)
    require(ready == (archive / "original").read_text())
    result = dict(windows_boot=windows_boot, disk=digest, ready=ready, guest=guest, job=job)
    if action != "checkpoint":
        require(before["ready"] == ready and before["guest"] != guest)
    if action != "rehearse":
        with (record if action == "checkpoint" else archive / "verified.json").open("w") as output:
            json.dump(result, output)
        os.sync()
    print(json.dumps(result), flush=True)


def main(action, job, *args):
    require(os.geteuid() == 0 and re.fullmatch("[a-f0-9]{20}", job))
    root = Path("/run") / ("cadra-vm-" + job)
    require(not root.is_symlink())
    if root.exists() and action != "crash":
        lock = (root / "owner").open("a+b")
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    if action in ("checkpoint", "resume-host", "rehearse", "discard-host"):
        host_checkpoint(root, action, job, *args)
    elif action == "stage":
        stage(root, *args)
    elif action == "clear":
        if root.exists():
            require(root.stat().st_uid == 0)
            boots = sorted(p.name for p in root.glob("????????-????-????-????-????????????"))
            print("Guest boots", *boots, flush=True)
            shutil.rmtree(root)
    else:
        require(root.is_dir() and root.stat().st_uid == 0)
        if action == "crash":
            intent, = args
            require(re.fullmatch("[0-9a-f]{64}", intent))
            (root / "pending").write_text(intent)
            poweroff(root)
        else:
            require(action in ("start", "restore"))
            boot(root, action, args)


if __name__ == "__main__":
    main(*sys.argv[1:])
