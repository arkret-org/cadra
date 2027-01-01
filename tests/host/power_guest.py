"""Boot an offline Linux VM twice per ext4 image. No host devices are passed through."""
import os
from pathlib import Path
import re
import shutil
import subprocess
import uuid


def output(*cmd):
    return subprocess.check_output(cmd, text=True).strip()


def prepare(executable, root, check):
    kernel = Path(os.environ["CADRA_TEST_KERNEL"]).resolve(strict=True)
    if not re.fullmatch(r"vmlinuz-[0-9.-]+-generic", kernel.name):
        raise ValueError("expected an Ubuntu generic test kernel")
    version = kernel.name.removeprefix("vmlinuz-")
    shutil.copyfile(kernel, root / "kernel")
    tree = root / "initramfs"
    for name in ["dev", "proc", "job", "sys", "tmp"]:
        (tree / name).mkdir(parents=True)
    shutil.copy(shutil.which("busybox"), tree / "busybox")
    subprocess.run(["strip", "-o", tree / "test", executable], check=True)
    for lib in re.findall(r"(/[^\s]+) \(", output("ldd", tree / "test")):
        target = tree / lib.lstrip("/")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(lib, target)
    modules = {}
    for driver in ("virtio_pci", "virtio_blk", "ext4"):
        for line in output("modprobe", "-S", version, "--show-depends", driver).splitlines():
            if not line.startswith("insmod "):
                continue
            source = Path(line.split()[1])
            if source in modules:
                continue
            name = f"mod{len(modules)}.ko"
            if source.suffix in (".zst", ".xz", ".gz"):
                with (tree / name).open("wb") as dest:
                    subprocess.run([{".zst": "zstd", ".xz": "xz", ".gz": "gzip"}[source.suffix],
                                    "-dc", source], stdout=dest, check=True)
            else:
                shutil.copyfile(source, tree / name)
            modules[source] = name
    loads = "\n".join(f"/busybox insmod /{name}" for name in modules.values())
    init = tree / "init"
    init.write_text(f"""#!/busybox sh
set -eu
/busybox mount -t devtmpfs devtmpfs /dev
/busybox mount -t proc proc /proc
/busybox mount -t sysfs sysfs /sys
echo CADRA_BOOT=$(/busybox cat /proc/sys/kernel/random/boot_id)
{loads}
for i in 1 2 3 4 5; do [ -b /dev/vda ] && break; /busybox sleep 1; done
/busybox mount -t ext4 /dev/vda /job
export CADRA_TEST_POWER_DIR=/job/outbox
case "$CADRA_TEST_POWER_PHASE" in
  verify-*) [ -d /job/outbox ] ;;
  *) /busybox mkdir -m 700 /job/outbox; /busybox sync ;;
esac
/test --ignored --exact {check} --nocapture --format=terse
/busybox umount /job
echo CADRA_RECOVERED=$CADRA_TEST_POWER_PHASE
/busybox poweroff -f
""")
    init.chmod(0o755)
    with (root / "ramfs").open("wb") as archive:
        subprocess.run(["cpio", "--quiet", "-o", "-H", "newc", "--owner=0:0"], cwd=tree,
                       input="".join(f"{p.relative_to(tree)}\n" for p in tree.rglob("*")).encode(),
                       stdout=archive, check=True)


def exercise(executable, root, check, phases, wait_for_cut):
    prepare(executable, root, check)
    for phase in phases:
        disk = root / (phase + ".ext4")
        subprocess.run(["mkfs.ext4", "-q", "-F", disk, "128M"], check=True)
        # SIGKILL cuts the entire VM, bypassing shutdown handlers and guest sync.
        command = ["qemu-system-x86_64", "-nodefaults", "-no-reboot", "-display", "none",
                   "-nic", "none", "-serial", "stdio", "-m", "768M", "-smp", "2",
                   "-accel", "kvm" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "tcg",
                   "-cpu", "host" if os.access("/dev/kvm", os.R_OK | os.W_OK) else "max", "-kernel", "kernel", "-initrd", "ramfs",
                   "-drive", f"if=virtio,format=raw,cache=none,file={disk.name}", "-append"]
        options = "console=ttyS0 quiet panic=1 random.trust_cpu=on CADRA_TEST_POWER_PHASE="
        writer = wait_for_cut(command + [options + phase], phase, cwd=root)
        result = subprocess.check_output(command + [options + "verify-" + phase], cwd=root,
                                         stdin=subprocess.DEVNULL, timeout=180, text=True)
        boot, = re.findall(r"^CADRA_BOOT=([0-9a-f-]+)", result, re.M)
        if (not writer or uuid.UUID(writer) == uuid.UUID(boot)
                or "CADRA_RECOVERED=verify-" + phase not in result
                or "test result: ok. 1 passed;" not in result):
            raise RuntimeError("missing successful guest verification: " + phase)
        print("verified guest after power loss", phase, uuid.UUID(boot), flush=True)
