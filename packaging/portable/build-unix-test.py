"""Cross-build portable test archives with Go and the Python standard library."""
import argparse
import hashlib
import io
import os
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[2]
VERSION = (ROOT / "internal/version/VERSION").read_text().strip()
if not re.fullmatch(r"\d+\.\d+\.\d+", VERSION):
    raise ValueError("invalid release version")
DIST = ROOT / "dist"
MARKER = f"# OverTop Portable Mode Marker v{VERSION}\n".encode()
CPUS = {"amd64": 0x01000007, "arm64": 0x0100000C}


def compile_go(folder, system, arch, name):
    target = folder / f"{name}-{arch}"
    env = dict(os.environ, GOOS=system, GOARCH=arch, CGO_ENABLED="0")
    subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false",
                    "-ldflags=-s -w", "-o", str(target), "./cmd/" + name],
                   cwd=ROOT, env=env, check=True)
    return target.read_bytes()


def universal(folder, name):
    # Keep the signed thin Mach-O images byte-for-byte, at 16 KiB boundaries.
    fat = bytearray(struct.pack(">II", 0xcafebabe, len(CPUS)) + bytes(20 * len(CPUS)))
    for index, (arch, cpu) in enumerate(CPUS.items()):
        thin = compile_go(folder, "darwin", arch, name)
        magic, actual, subtype, kind = struct.unpack_from("<IIII", thin)
        if (magic, actual, kind) != (0xfeedfacf, cpu, 2):
            raise ValueError("unexpected Mach-O header")
        fat.extend(bytes(-len(fat) % 16384))
        struct.pack_into(">IIIII", fat, 8 + index * 20, cpu, subtype, len(fat), len(thin), 14)
        fat.extend(thin)
    return bytes(fat)


def mac(folder):
    app = "OverTop.app/Contents/"
    path = folder / f"overtop-{VERSION}-portable-macos-universal-test.zip"
    spec = (ROOT / "packaging/portable/build-macos.sh").read_text(encoding="utf-8")
    xml = spec.split('Info.plist" <<EOF\n', 1)[1].split("\nEOF", 1)[0].replace("${VERSION}", VERSION)
    info = plistlib.loads(xml.encode())
    if info["CFBundleVersion"] != VERSION or info["CFBundleExecutable"] != "overtop":
        raise ValueError("invalid Info.plist")
    cli = universal(folder, "otop")
    entries = {
        "otop": (cli, 0o755), "portable.toml": (MARKER, 0o644),
        app + "Info.plist": (plistlib.dumps(info), 0o644),
        app + "Resources/overtop.icns": ((ROOT / "packaging/icons/overtop.icns").read_bytes(), 0o644),
        app + "MacOS/overtop": (universal(folder, "overtop"), 0o755),
        app + "MacOS/otop": (cli, 0o755),
    }
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as z:
        for name, (data, mode) in entries.items():
            entry = zipfile.ZipInfo(name)
            entry.create_system = 3
            entry.external_attr = (0o100000 | mode) << 16
            z.writestr(entry, data, compress_type=zipfile.ZIP_DEFLATED)
    with zipfile.ZipFile(path) as z:
        if z.testzip() or set(z.namelist()) != set(entries):
            raise ValueError("invalid app archive")
    return path


def linux(folder, arch):
    name = f"overtop-{VERSION}-portable-linux-{arch}"
    path = folder / (name + ".tar.gz")
    with tarfile.open(path, "w:gz", compresslevel=6) as tar:
        for file in ["otop", "overtop", "portable.toml"]:
            if file == "portable.toml":
                data = MARKER
            else:
                data = compile_go(folder, "linux", arch, file)
                machine = 62 if arch == "amd64" else 183
                if data[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", data, 18)[0] != machine:
                    raise ValueError("unexpected ELF")
            item = tarfile.TarInfo(name + "/" + file)
            item.size, item.mode = len(data), 0o644 if file == "portable.toml" else 0o755
            tar.addfile(item, io.BytesIO(data))
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target", choices=["macos", "linux-amd64", "linux-arm64", "all"])
    target = parser.parse_args().target
    DIST.mkdir(exist_ok=True)
    for system in ("macos", "linux-amd64", "linux-arm64"):
        if target not in (system, "all"):
            continue
        with tempfile.TemporaryDirectory(dir=DIST) as tmp:
            folder = Path(tmp)
            path = mac(folder) if system == "macos" else linux(folder, system.split("-")[1])
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            path.replace(DIST / path.name)
            (DIST / (path.name + ".sha256")).write_bytes(f"{digest}  {path.name}\n".encode())
            print(path.name, digest, flush=True)

