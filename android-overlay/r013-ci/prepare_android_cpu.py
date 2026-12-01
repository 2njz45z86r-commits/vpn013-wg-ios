"""Keep ARM64 feature detection usable when Android hides auxv or translates ARM code."""
import hashlib
import json
import shutil
import subprocess
from pathlib import Path


def prepare_android_cpu(module, output, modfile):
    name = "golang.org/x/sys"
    data = json.loads(subprocess.check_output(
        ["go", "list", "-m", "-json", name], cwd=module
    ))
    if data["Version"] != "v0.50.0":
        raise ValueError("Review Android ARM64 feature detection for this x/sys version")
    target = output / "android-sys"
    shutil.copytree(Path(data["Dir"]), target, copy_function=shutil.copyfile)
    source = target / "cpu" / "cpu_linux_arm64.go"
    if hashlib.sha256(source.read_bytes()).hexdigest() != "1f0f5c5f113cf222529b724855e636312388dc5f2bac1d4b71620422ea9baf4a":
        raise ValueError("Unexpected upstream ARM64 feature detection source")
    original = source.read_text(encoding="utf-8")
    condition = "if linuxKernelCanEmulateCPUID() {"
    imports = 'import (\n'
    if original.count(condition) != 1 or original.count(imports) != 1:
        raise ValueError("Unexpected x/sys ARM64 CPU detection source")
    # A kernel version cannot establish that an ARM translator emulates MRS.
    # Keep the upstream HWCAP fast path and use its cpuinfo fallback on Android.
    patched = original.replace(imports, imports + '\t"runtime"\n').replace(
        condition, 'if runtime.GOOS != "android" && linuxKernelCanEmulateCPUID() {'
    )
    source.write_text(patched, encoding="utf-8", newline="\n")
    subprocess.run(["go", "mod", "edit", "-modfile=" + str(modfile),
                    "-replace=" + name + "=" + str(target)], cwd=module, check=True)
