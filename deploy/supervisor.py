"""Cadra job owner. One private controller pipe, one job directory, one service identity."""
import ctypes
import os
from pathlib import Path
import secrets
import stat
import struct
import subprocess
import sys
import threading


def require(ok):
    if not ok:
        raise RuntimeError("job refused")


def protect(data, decrypt=False):
    # User-bound Windows DPAPI. Do not allow interactive prompts or machine scope.
    class Blob(ctypes.Structure):
        _fields_ = [("size", ctypes.c_uint32), ("data", ctypes.c_void_p)]
    buf = ((ctypes.c_ubyte * len(data)).from_buffer(data) if isinstance(data, bytearray)
           else ctypes.create_string_buffer(data))
    src = Blob(len(data), ctypes.addressof(buf))
    out = Blob()
    op = ctypes.windll.crypt32.CryptUnprotectData if decrypt else ctypes.windll.crypt32.CryptProtectData
    require(op(ctypes.byref(src), None, None, None, None, 1, ctypes.byref(out)))
    try:
        if decrypt:
            require(out.size == 32)
            key = bytearray(out.size)
            ctypes.memmove(ctypes.addressof(ctypes.c_ubyte.from_buffer(key)), out.data, out.size)
            return key
        return ctypes.string_at(out.data, out.size)
    finally:
        ctypes.memset(out.data, 0, out.size)
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(out.data))


def persist(path, data):
    temp = path.with_name(secrets.token_hex(16) + ".pending")
    with temp.open("xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    # Publish only a complete file, never replace a service credential or an intent.
    os.link(temp, path)
    temp.unlink()
    if os.name != "nt":
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def systemd_seed(path):
    require(path.is_absolute())
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb", buffering=0) as file:
        info = os.fstat(file.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_size == 32)
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            # DynamicUser credentials are root-owned. The group bits encode
            # the ACL mask. Accept only the exact per-UID read-only grant.
            require(info.st_uid == 0 and stat.S_IMODE(info.st_mode) == 0o440)
            acl = os.getxattr(file.fileno(), "system.posix_acl_access")
            require(struct.unpack("<I", acl[:4]) == (2,))
            undefined = 0xffffffff
            require(list(struct.iter_unpack("<HHI", acl[4:])) == [
                (1, 4, undefined), (2, 4, os.geteuid()), (4, 0, undefined),
                (16, 4, undefined), (32, 0, undefined)])
        key = bytearray(32)
        try:
            require(file.readinto(key) == len(key) and not file.read(1))
            return key
        except BaseException:
            key[:] = bytes(len(key))
            raise


def credential():
    if os.name == "nt":
        path = Path(os.environ["CADRA_PROTECTED_KEY"])
        require(path.is_absolute() and path.is_file() and not path.is_symlink())
        key = protect(path.read_bytes(), True)
    else:
        path = Path(os.environ["CREDENTIALS_DIRECTORY"]) / "cadra.seed"
        key = systemd_seed(path)
    require(len(key) == 32)
    return key


def run():
    os.umask(0o077)
    if sys.argv[1:] == ["--provision"]:
        path = Path(os.environ["CADRA_PROTECTED_KEY"])
        require(os.name == "nt" and path.is_absolute())
        key = bytearray(32)
        try:
            buffer = (ctypes.c_ubyte * 32).from_buffer(key)
            require(ctypes.windll.bcrypt.BCryptGenRandom(None, buffer, len(key), 2) == 0)
            persist(path, protect(key))
        finally:
            key[:] = bytes(len(key))
        return
    require(len(sys.argv) == 1)
    job = Path(os.environ["CADRA_JOB"])
    require(job.is_absolute() and job.is_dir() and not job.is_symlink())
    if os.name != "nt":
        require(not job.stat().st_mode & 0o077 and job.stat().st_uid == os.getuid())
    lock = (job / "owner.lock").open("a+b")
    if os.name == "nt":
        import msvcrt
        msvcrt.setmode(0, os.O_BINARY)
        msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    else:
        import fcntl
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    outbox = job / "outbox"
    outbox.mkdir(mode=0o700, exist_ok=True)
    require(not outbox.is_symlink() and outbox.is_dir())
    worker = Path(__file__).resolve().with_name("cadra.exe" if os.name == "nt" else "cadra")
    env = {k: os.environ[k] for k in (
        "CADRA_STATION", "CADRA_DESTINATION", "CADRA_DOMAIN", "CADRA_SIGNING_METHOD",
        "CADRA_FOCUS")}
    for name in ("CADRA_TRUST_ROOT", "CADRA_VERIFIED_ROUTE", "CADRA_CAPTURE_MAX_BYTES", "CADRA_CAPTURE_MAX_MS"):
        if name in os.environ:
            env[name] = os.environ[name]
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    scratch = job / "scratch"
    scratch.mkdir(mode=0o700, exist_ok=True)
    require(scratch.is_dir() and not scratch.is_symlink())
    if os.name != "nt":
        require(scratch.stat().st_uid == os.getuid() and not scratch.stat().st_mode & 0o077)
    env.update(TEMP=str(scratch), TMP=str(scratch), TMPDIR=str(scratch))
    env["CADRA_OUTBOX"] = str(outbox)
    ledger = job / "intent"
    def digest(value):
        require(len(value) == 64 and all(c in "0123456789abcdef" for c in value))
        return value
    if ledger.exists():
        intent = digest(ledger.read_text("ascii"))
        signed = outbox / (intent + ".signed")
        if signed.exists():
            # Do not load a key to return a previously signed original.
            handle = digest(signed.read_text("ascii"))
            subprocess.run([worker, handle], env=env, stdin=subprocess.DEVNULL, check=True)
            return
        env["CADRA_RESUME_INTENT"] = intent
    elif any(outbox.iterdir()):
        # Publication precedes the controller acknowledgement. Recover only
        # the unique, completely linked intent. The worker verifies the digest,
        # renewed Stop and complete service binding before it may upload.
        entries = list(outbox.iterdir())
        intents = [p for p in entries if p.suffix == ".intent"]
        require(len(intents) == 1 and all(p.suffix in (".intent", ".pending") for p in entries))
        require(not intents[0].is_symlink() and intents[0].is_file())
        intent = digest(intents[0].stem)
        env["CADRA_RESUME_INTENT"] = intent
    else:
        intent = None
    env.update(CADRA_KEY_PIPE="1", CADRA_JOB=str(job))
    with subprocess.Popen([worker], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          bufsize=0) as child:
        def send(data):
            view = memoryview(data)
            while view:
                n = child.stdin.write(view)
                require(n)
                child.stdin.flush()
                view = view[n:]
        def relay():
            try:
                block = bytearray(65536)
                with os.fdopen(os.dup(0), "rb", buffering=0) as source:
                    while count := source.readinto(block):
                        try:
                            send(memoryview(block)[:count])
                        finally:
                            block[:count] = bytes(count)
            except OSError:
                pass
            finally:
                child.stdin.close()
        try:
            key = credential()
            try:
                send(key)
            finally:
                key[:] = bytes(len(key))
            threading.Thread(target=relay, daemon=True).start()
            for line in child.stdout:
                if line.startswith(b"CADRA_INTENT="):
                    current = digest(line.split(b"=", 1)[1].strip().decode("ascii"))
                    require(intent is None or intent == current)
                    require(not ledger.is_symlink() and digest(ledger.read_text("ascii")) == current)
                    intent = current
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
            require(child.wait(timeout=5) == 0)
        finally:
            if child.poll() is None:
                child.kill()


if __name__ == "__main__":
    try:
        run()
    except Exception:
        sys.exit("Cadra supervisor refused the job")
