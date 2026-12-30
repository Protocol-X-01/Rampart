#!/usr/bin/env python3
"""Build a downloadable Rampart archive for the current OS and architecture."""

from __future__ import annotations

import hashlib
import os
import platform
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist"
TOOLS = (
    ("rampart-verify", ROOT / "testing" / "verify_detections.py"),
    ("rampart-probe", ROOT / "integrations" / "env_probe.py"),
    ("rampart-siem", ROOT / "integrations" / "siem_export.py"),
    ("rampart-mock", ROOT / "testing" / "mock_attack.py"),
)


def target_name() -> str:
    system = platform.system().lower()
    machine = platform.machine().lower()
    arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64", "arm64": "arm64"}.get(machine)
    os_name = {"linux": "linux", "darwin": "darwin", "windows": "windows"}.get(system)
    if not arch or not os_name:
        raise SystemExit(f"unsupported platform {system}/{machine}")
    return f"{os_name}-{arch}"


def exe_name(name: str) -> str:
    return f"{name}.exe" if platform.system() == "Windows" else name


def run(cmd: list[str], **kwargs) -> None:
    subprocess.run(cmd, check=True, **kwargs)


def freeze(name: str, script: Path, work: Path) -> Path:
    dist = work / "freeze"
    build = work / "build" / name
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconfirm", "--clean", "--onefile",
        "--name", name,
        "--distpath", str(dist),
        "--workpath", str(build),
        "--specpath", str(work / "spec"),
        "--paths", str(ROOT / "integrations"),
        "--hidden-import", "siem_export",
        "--collect-all", "sigma",
        "--collect-all", "yara",
        str(script),
    ]
    run(cmd)
    built = dist / exe_name(name)
    if not built.exists():
        raise SystemExit(f"missing frozen binary {built}")
    return built


def copy_tree(src: Path, dest: Path) -> None:
    if dest.exists():
        shutil.rmtree(dest)
    shutil.copytree(src, dest)


def smoke(pack: Path) -> None:
    env = os.environ.copy()
    env["RAMPART_ROOT"] = str(pack)
    verify = pack / exe_name("rampart-verify")
    probe = pack / exe_name("rampart-probe")
    siem = pack / exe_name("rampart-siem")
    mock = pack / exe_name("rampart-mock")
    run([str(verify)], cwd=pack, env=env)
    run([str(probe)], cwd=pack, env=env, stdout=subprocess.DEVNULL)
    run([str(siem), "--profile", "ecs"], cwd=pack, env=env, stdout=subprocess.DEVNULL)
    run([str(mock), "--scenario", "full"], cwd=pack, env=env)


def archive(pack: Path, slug: str) -> Path:
    DIST.mkdir(exist_ok=True)
    if platform.system() == "Windows":
        out = DIST / f"{pack.name}.zip"
        if out.exists():
            out.unlink()
        with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for path in sorted(pack.rglob("*")):
                zf.write(path, path.relative_to(pack.parent))
    else:
        out = DIST / f"{pack.name}.tar.gz"
        if out.exists():
            out.unlink()
        with tarfile.open(out, "w:gz") as tf:
            tf.add(pack, arcname=pack.name)
    digest = hashlib.sha256(out.read_bytes()).hexdigest()
    (DIST / f"{out.name}.sha256").write_text(f"{digest}  {out.name}\n", encoding="ascii")
    print(f"wrote {out} ({slug})")
    return out


def main() -> int:
    version = os.environ.get("RELEASE_VERSION", "dev").lstrip("v")
    slug = target_name()
    pack = DIST / f"rampart-{version}-{slug}"
    work = DIST / f"work-{slug}"
    if pack.exists():
        shutil.rmtree(pack)
    if work.exists():
        shutil.rmtree(work)
    pack.mkdir(parents=True)
    work.mkdir(parents=True)
    for name, script in TOOLS:
        built = freeze(name, script, work)
        shutil.copy2(built, pack / exe_name(name))
        if platform.system() != "Windows":
            os.chmod(pack / exe_name(name), 0o755)
    copy_tree(ROOT / "detections", pack / "detections")
    copy_tree(ROOT / "integrations", pack / "integrations")
    copy_tree(ROOT / "testing" / "fixtures", pack / "testing" / "fixtures")
    for filename in ("LICENSE", "NOTICE", "README.md"):
        shutil.copy2(ROOT / filename, pack / filename)
    (pack / "DOWNLOAD.txt").write_text(
        "Rampart downloadable tools\n"
        "Run rampart-verify, rampart-probe, rampart-siem, and rampart-mock from this directory.\n"
        "Keep the detections/, integrations/, and testing/fixtures folders beside the binaries.\n",
        encoding="utf-8",
    )
    smoke(pack)
    archive(pack, slug)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
