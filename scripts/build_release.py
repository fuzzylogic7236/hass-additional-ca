"""Build a deterministic flat ZIP from a clean committed component tree."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile, ZipInfo

ROOT = Path(__file__).resolve().parents[1]
PREFIX = "custom_components/additional_ca/"
FILES = {"__init__.py", "trust.py", "manifest.json", "brand/icon.png", "brand/icon@2x.png"}


def git(*args):
    return subprocess.check_output(["git", "-C", str(ROOT), *args])


def build(destination):
    commit = git("rev-parse", "HEAD").decode().strip()
    if git("status", "--porcelain", "--", PREFIX):
        raise SystemExit("Commit all component changes before building")
    tracked = git("ls-tree", "-r", "--name-only", commit, "--", PREFIX).decode().splitlines()
    if set(tracked) != {PREFIX + name for name in FILES}:
        raise SystemExit("Component file list changed. Review the allowlist.")
    files = {name: git("show", f"{commit}:{PREFIX}{name}") for name in sorted(FILES)}
    manifest = json.loads(files["manifest.json"])
    if manifest["requirements"] or manifest["domain"] != "additional_ca":
        raise SystemExit("Unexpected manifest or new dependencies")
    destination.mkdir(parents=True, exist_ok=True)
    bundle = destination / "additional_ca.zip"
    checksum = destination / "additional_ca.zip.sha256"
    if checksum.exists() or bundle.exists():
        raise SystemExit("Choose an empty output directory")
    with ZipFile(bundle, "x") as archive:
        for name, data in files.items():
            info = ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, data)
    digest = sha256(bundle.read_bytes()).hexdigest()
    checksum.write_text(f"{digest}  {bundle.name}\n", encoding="ascii", newline="\n")
    print(manifest["version"], commit, digest)


if __name__ == "__main__":
    build(Path(sys.argv[1]) if len(sys.argv) == 2 else ROOT / "dist")
