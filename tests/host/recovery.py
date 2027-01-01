"""Crash the isolated checkpoint writer and require a new reader for each cut."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading

CHECK = "delivery::worker::outbox::persistence_tests::power_loss_checkpoint"
PHASES = ("before", "staged", "signed")


def build():
    lines = subprocess.check_output(
        ["cargo", "test", "--locked", "--lib", "--no-run", "--message-format=json"],
        text=True,
    )
    binary, = [item["executable"] for item in map(json.loads, lines.splitlines())
               if item.get("executable") and item["target"]["name"] == "cadra"
               and item["profile"]["test"]]
    builds = subprocess.check_output(
        ["cargo", "build", "--locked", "--bin", "cadra", "--message-format=json"],
        text=True,
    )
    worker, = [item["executable"] for item in map(json.loads, builds.splitlines())
               if item.get("executable") and item["target"]["name"] == "cadra"]
    return Path(binary).resolve(strict=True), Path(worker).resolve(strict=True)


def wait_for_cut(command, phase, **kwargs):
    # Kill only this child, never the runner or a guest selected by the caller.
    with subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                          stdin=subprocess.DEVNULL, **kwargs) as child:
        timeout = threading.Timer(180, child.kill)
        timeout.start()
        boot = None
        try:
            for raw in child.stdout:
                line = raw.decode(errors="replace").strip()
                if line == "CADRA_TEST_POWER_CUT=" + phase:
                    if child.poll() is not None:
                        raise RuntimeError("checkpoint writer already exited")
                    child.kill()
                    child.wait(timeout=10)
                    if child.returncode == 0:
                        raise RuntimeError("unexpected graceful shutdown")
                    return boot
                if line.startswith(("insmod:", "mount:", "Kernel panic", "qemu-system-", "/init:", "thread ")):
                    print(line[:250], flush=True)
                if line.startswith("CADRA_BOOT="):
                    boot = line.split("=", 1)[1]
                    print(line, flush=True)
            raise RuntimeError("checkpoint not reached: " + phase)
        finally:
            timeout.cancel()
            if child.poll() is None:
                child.kill()


def verify_worker(worker, job, phase, env):
    # No signing pipe, credentials, network route or secrets in this process.
    outbox = job / "outbox"
    intent = (job / "intent").read_text(encoding="ascii")
    settings = dict(env, CADRA_SUPERVISED="1", CADRA_OUTBOX=str(outbox))
    command = [worker]
    if phase == "before":
        settings["CADRA_RESUME_INTENT"] = intent
    else:
        expected = (job / "expected").read_text(encoding="ascii")
        command.extend([intent, expected])
    result = subprocess.run(command, env=settings, stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=30)
    if phase == "before":
        if (result.returncode != 1 or result.stdout
                or result.stderr.strip() != b"Cadra refused recording (Expired)"):
            raise RuntimeError("expired Stop must fail before any credential request")
    else:
        ready = (outbox / (intent + ".ready")).read_bytes()[64:]
        if (result.returncode or result.stdout != b"CADRA_READY=" + ready + b"\n"
                or hashlib.sha256(ready).hexdigest() != expected):
            raise RuntimeError("credential-free worker replay changed the signed Ready")


def supervised_replay(supervisor, job, phase):
    # Run the deployed supervisor before the test reader can finish a staged link.
    # Neither a credential path nor a trusted route is available.
    env = dict(CADRA_JOB=str(job), CADRA_STATION="https://station.example",
               CADRA_DOMAIN="example", CADRA_FOCUS="test-focus",
               CADRA_SIGNING_METHOD="did:web:media.example#recording",
               CADRA_DESTINATION="ak:did_core:web:station.example")
    if os.name == "nt":
        env["SystemRoot"] = os.environ["SystemRoot"]
    intent = (job / "intent").read_text(encoding="ascii")
    outbox = job / "outbox"
    target = outbox / (intent + ".ready")
    if target.exists() != (phase == "signed"):
        raise RuntimeError("unexpected publication state")
    if phase == "staged":
        stage, = outbox.glob("*.ready.*.pending")
    else:
        stage = target
    original = stage.read_bytes()[64:]
    command = [sys.executable, "-I", "-B", supervisor]
    for _ in range(2):
        result = subprocess.run(command, env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=25)
        if (result.returncode or result.stdout != b"CADRA_READY=" + original + b"\n"
                or target.read_bytes()[64:] != original):
            raise RuntimeError("supervisor did not replay the exact signed bytes")
    orphan = outbox / "old.index"
    orphan.write_bytes(b"untrusted")
    for _ in range(2):
        result = subprocess.run(command, env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, timeout=25)
        if (result.returncode != 1 or result.stdout or b"isolated job" not in result.stderr
                or orphan.read_bytes() != b"untrusted" or target.read_bytes()[64:] != original):
            raise RuntimeError("legacy entry was not isolated on restart")
    orphan.unlink()


def native(binary, worker, root):
    deployment = root / "bin"
    subprocess.run([sys.executable, "-I", "-B", "deploy/install.py", "--worker", worker,
                    "--destination", deployment], check=True, stdout=subprocess.DEVNULL)
    command = [binary, "--ignored", "--exact", CHECK, "--nocapture", "--format=terse"]
    for phase in PHASES:
        job = root / phase
        job.mkdir(mode=0o700)
        env = {k: v for k, v in os.environ.items() if not k.startswith("CADRA_")}
        env.update(CADRA_TEST_POWER_DIR=str(job), CADRA_TEST_POWER_PHASE=phase)
        wait_for_cut(command, phase, env=env)
        if phase != "before":
            supervised_replay(deployment / "supervisor.py", job, phase)
        env["CADRA_TEST_POWER_PHASE"] = "verify-before" if phase == "before" else "verify-signed"
        result = subprocess.check_output(command, env=env, timeout=60, text=True,
                                         stdin=subprocess.DEVNULL)
        if "test result: ok. 1 passed;" not in result:
            raise RuntimeError("missing recovery test: " + phase)
        verify_worker(worker, job, phase, env)
        print("verified fresh process and credential-free worker", phase, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--guest", action="store_true", help="also power cut disposable Linux guests")
    args = parser.parse_args()
    artifacts = Path("artifacts/recovery").resolve()
    artifacts.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=artifacts) as tmp:
        executable, worker = build()
        native(executable, worker, Path(tmp))
        if args.guest:
            from power_guest import exercise
            exercise(executable, Path(tmp), CHECK, PHASES, wait_for_cut)
