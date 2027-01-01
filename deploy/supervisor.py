"""Cadra job owner. One private controller pipe, one job directory, one service identity."""
import ctypes
import os
import io
from pathlib import Path
import secrets
import signal
import time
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


def windows_job(child):
    # Assign before injecting the seed, so no sealer can escape the job.
    from ctypes import wintypes as w
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateJobObjectW.restype = w.HANDLE
    handle = w.HANDLE(kernel.CreateJobObjectW(None, None))
    require(handle.value)

    class Limits(ctypes.Structure):
        _fields_ = [("times", ctypes.c_int64 * 2), ("flags", w.DWORD),
                    ("working_set", ctypes.c_size_t * 2), ("active", w.DWORD),
                    ("affinity", ctypes.c_size_t), ("priority", w.DWORD), ("schedule", w.DWORD)]

    class Extended(ctypes.Structure):
        _fields_ = [("basic", Limits), ("io", ctypes.c_uint64 * 6), ("memory", ctypes.c_size_t * 4)]

    limits = Extended()
    limits.basic.flags = 0x2000  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    try:
        require(kernel.SetInformationJobObject(handle, 9, ctypes.byref(limits), ctypes.sizeof(limits)))
        require(kernel.AssignProcessToJobObject(handle, w.HANDLE(int(child._handle))))
        return handle
    except BaseException:
        kernel.CloseHandle(handle)
        raise


class JobWatch:
    def __init__(self, child):
        self.child = child
        self.handle = windows_job(child) if os.name == "nt" else None
        self.condition = threading.Condition()
        self.end = time.monotonic() + 15
        self.thread = threading.Thread(target=self.monitor, daemon=True)
        self.thread.start()

    def arm(self, milliseconds):
        require(0 < milliseconds <= 120000)
        with self.condition:
            now = time.monotonic()
            require(now < self.end)
            self.end = now + milliseconds / 1000
            self.condition.notify()

    def monitor(self):
        with self.condition:
            while self.end is not None:
                left = self.end - time.monotonic()
                if left <= 0:
                    try:
                        self.terminate()
                    finally:
                        # stdout may be blocked behind an unresponsive controller.
                        os._exit(124)
                self.condition.wait(left)

    def terminate(self):
        if self.handle is not None:
            ctypes.windll.kernel32.CloseHandle(self.handle)
        else:
            try:
                os.killpg(self.child.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        self.child.wait(timeout=2)

    def close(self):
        with self.condition:
            self.end = None
            self.condition.notify()
        self.thread.join()
        self.terminate()


def digest(value):
    require(len(value) == 64 and all(c in "0123456789abcdef" for c in value))
    return value


class IsolationError(RuntimeError):
    """Only fixed reason codes may leave the private job directory."""


def inspect_outbox(outbox, ledger):
    # The job lock is held. Never delete or relocate suspect records: this
    # directory must stay blocked, even when the service manager restarts it.
    if ledger.is_symlink() or (ledger.exists() and (
            not ledger.is_file() or ledger.stat().st_size != 64)):
        raise IsolationError("invalid-ledger")
    entries = set()
    for item in outbox.iterdir():
        if item.is_symlink() or not item.is_file() or len(entries) >= 3:
            raise IsolationError("unexpected-entry")
        entries.add(item.name)
    if not entries and not ledger.exists():
        return None, False
    intents = [name[:-7] for name in entries if name.endswith(".intent")]
    if len(intents) != 1:
        raise IsolationError("missing-or-ambiguous-intent")
    try:
        intent = digest(intents[0])
    except RuntimeError:
        raise IsolationError("invalid-intent") from None
    if ledger.exists() and ledger.read_bytes() != intent.encode("ascii"):
        raise IsolationError("ledger-conflict")
    entries.remove(intent + ".intent")
    if not entries:
        return intent, False
    if not ledger.exists():
        raise IsolationError("unbound-record")
    entries.discard(intent + ".ready")
    if entries:
        if len(entries) != 1:
            raise IsolationError("ambiguous-stage")
        prefix = intent + ".ready."
        name = entries.pop()
        salt = name[len(prefix):-len(".pending")]
        if not (name.startswith(prefix) and name.endswith(".pending")
                and 1 <= len(salt) <= 39 and salt.isascii() and salt.isdecimal()
                and str(int(salt)) == salt and int(salt) < 1 << 128):
            raise IsolationError("unexpected-record")
    # Only the worker may authenticate or publish a signed stage. Do not
    # provide credentials or fall back to a new signature on any failure.
    return intent, True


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
    for name in ("CADRA_TRUST_ROOT", "CADRA_VERIFIED_ROUTE", "CADRA_CAPTURE_MAX_BYTES", "CADRA_CAPTURE_MAX_MS", "CADRA_DEDUP_MAX_BYTES"):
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
    intent, signed = inspect_outbox(outbox, ledger)
    if signed:
        try:
            subprocess.run([worker, intent], env=env, stdin=subprocess.DEVNULL,
                           check=True, timeout=15)
        except subprocess.SubprocessError:
            raise IsolationError("unverified-ready") from None
        return
    if intent is not None:
        # The worker checks the intent and current authority before upload.
        env["CADRA_RESUME_INTENT"] = intent
    else:
        dedup = Path(os.environ["CADRA_DEDUP_DIR"])
        require(dedup.is_absolute() and dedup.is_dir() and not dedup.is_symlink())
        require(not dedup.resolve().is_relative_to(job.resolve())
                and not job.resolve().is_relative_to(dedup.resolve()))
        env["CADRA_DEDUP_DIR"] = str(dedup)
    env.update(CADRA_KEY_PIPE="1", CADRA_JOB=str(job), CADRA_SUPERVISED="1")
    with subprocess.Popen([worker], env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          start_new_session=os.name != "nt", bufsize=0) as child:
        try:
            watch = JobWatch(child)
        except BaseException:
            child.kill()
            raise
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
            started = False
            output = io.BufferedReader(child.stdout)
            while line := output.readline(262208):
                require(line.endswith(b"\n"))
                if line.startswith(b"CADRA_TIMEOUT_MS="):
                    watch.arm(int(line.split(b"=", 1)[1]))
                    continue
                if line.strip() == b"CADRA_KEY_REQUEST":
                    require(not started)
                    started = True
                    key = credential()
                    try:
                        send(key)
                    finally:
                        key[:] = bytes(len(key))
                    threading.Thread(target=relay, daemon=True).start()
                    continue
                require(started)
                if line.startswith(b"CADRA_INTENT="):
                    current = digest(line.split(b"=", 1)[1].strip().decode("ascii"))
                    require(intent is None or intent == current)
                    require(not ledger.is_symlink() and digest(ledger.read_text("ascii")) == current)
                    intent = current
                sys.stdout.buffer.write(line)
                sys.stdout.buffer.flush()
            require(child.wait(timeout=5) == 0)
        finally:
            watch.close()


if __name__ == "__main__":
    try:
        run()
    except IsolationError as error:
        sys.exit(f"Cadra isolated job for offline audit ({error})")
    except Exception:
        sys.exit("Cadra supervisor refused the job")
