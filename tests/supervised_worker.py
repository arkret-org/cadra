"""Drive a staged worker without a Station or any production credentials."""
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile


def main():
    root = Path(__file__).resolve().parents[1]
    with tempfile.TemporaryDirectory() as folder:
        folder = Path(folder)
        staged = folder / "bin"
        subprocess.run([sys.executable, "-I", "-B", root / "deploy/install.py",
                        "--worker", sys.argv[1], "--destination", staged], check=True)
        command = [sys.executable, "-I", "-B", staged / "supervisor.py"]
        job = folder / "job"
        dedup = folder / "dedup"
        job.mkdir(mode=0o700)
        dedup.mkdir(mode=0o700)
        env = dict(CADRA_JOB=str(job), CADRA_DEDUP_DIR=str(dedup),
                   CADRA_STATION="https://station.example", CADRA_DOMAIN="example",
                   CADRA_FOCUS="test-focus", CADRA_SIGNING_METHOD="did:web:media.example#capture",
                   CADRA_DESTINATION="ak:did_core:web:station.example",
                   CADRA_VERIFIED_ROUTE=str(folder / "unavailable"))
        if os.name == "nt":
            assert (staged / "windows_transcribe.ps1").is_file()
            env.update(SystemRoot=os.environ["SystemRoot"],
                       CADRA_PROTECTED_KEY=str(folder / "seed.dpapi"))
            subprocess.run([*command, "--provision"], env=env, check=True)
        else:
            env["CREDENTIALS_DIRECTORY"] = str(folder)
            seed = folder / "cadra.seed"
            seed.write_bytes(secrets.token_bytes(32))
            seed.chmod(0o400)
        with subprocess.Popen(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as child:
            child.stdin.write(b"go\n")
            child.stdin.flush()
            try:
                assert child.wait(timeout=21) != 0
            finally:
                if child.poll() is None:
                    child.kill()
            lines = child.stdout.read().splitlines()
            assert len(lines) == 3 and lines[-1] == b"CADRA_WAITING", lines
        # A new supervisor must acquire the same lock immediately.
        result = subprocess.run(command, env=env, input=b"go\nabort\n",
                                timeout=10, stdout=subprocess.PIPE, check=True)
        assert result.stdout.splitlines() == lines
        assert not list((job / "outbox").iterdir())
        # Unknown orphaned signed data cannot trigger another key request.
        (job / "outbox" / ("a" * 64 + ".json")).write_bytes(b"orphan")
        result = subprocess.run(command, env=env, input=b"go\nabort\n",
                                timeout=10, stdout=subprocess.PIPE)
        assert result.returncode != 0 and not result.stdout


if __name__ == "__main__":
    main()
