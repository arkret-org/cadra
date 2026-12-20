"""Check local Cadra continuity. Does not schedule, initiate or simulate a Windows reboot."""
import os
from pathlib import Path
import re
import subprocess
import sys


def main(action, job, distro):
    if (os.name != "nt" or action not in ("checkpoint", "rehearse", "resume-host", "discard-host")
            or not re.fullmatch("[0-9a-f]{20}", job) or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", distro)):
        raise ValueError("invalid Windows test host arguments")
    system = Path(os.environ["SystemRoot"]) / "System32"
    boot = subprocess.check_output([
        system / "WindowsPowerShell/v1.0/powershell.exe", "-NoProfile", "-NonInteractive",
        "-Command", "(Get-CimInstance Win32_OperatingSystem).LastBootUpTime.ToUniversalTime().Ticks"
    ], text=True).strip()
    script = Path(__file__).resolve().with_name("local_vm.py")
    mounted = "/mnt/" + script.drive[0].lower() + script.as_posix()[2:]
    subprocess.run([system / "wsl.exe", "-d", distro, "-u", "root", "--exec", "/usr/bin/python3",
                    "-I", "-B", mounted, action, job, boot], check=True, timeout=150)


if __name__ == "__main__":
    main(*sys.argv[1:])
