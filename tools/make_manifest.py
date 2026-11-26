"""Rebuild SHA256SUMS and MANIFEST.json's file list from the files git tracks. Run before every release, after
`git add` (it hashes the staged content).

    python tools/make_manifest.py [--check]

--check exits 1 if either file is out of date (for CI) instead of rewriting them.
"""
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP = {"SHA256SUMS", "MANIFEST.json"}


def tracked():
    out = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    files = [p for p in out.splitlines() if p and p not in SKIP]
    # leave out files marked export-ignore: they never ship, so the published checksums must not list them
    attrs = subprocess.run(["git", "check-attr", "export-ignore", "--", *files], cwd=ROOT, capture_output=True, text=True, check=True).stdout
    ignored = {line.split(": export-ignore: ")[0] for line in attrs.splitlines() if line.endswith(": set")}
    return sorted(p for p in files if p not in ignored)


def main():
    check = "--check" in sys.argv
    files = []
    for rel in tracked():
        # hash what git stores (LF line endings), not the working copy: a Windows checkout may hold CRLF copies
        data = subprocess.run(["git", "show", f":{rel}"], cwd=ROOT, capture_output=True, check=True).stdout
        files.append({"path": rel, "sizeBytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
    man_p = ROOT / "MANIFEST.json"
    man = json.loads(man_p.read_text(encoding="utf-8"))
    man["files"] = files
    man_text = json.dumps(man, indent=2) + "\n"
    sums = [(hashlib.sha256(man_text.encode()).hexdigest(), "MANIFEST.json")] + [(f["sha256"], f["path"]) for f in files]
    sums_text = "".join(f"{h}  {p}\n" for h, p in sorted(sums, key=lambda x: x[1]))
    sums_p = ROOT / "SHA256SUMS"
    if check:
        stale = [p.name for p, t in ((man_p, man_text), (sums_p, sums_text)) if p.read_bytes().decode("utf-8").replace("\r\n", "\n") != t]
        if stale:
            print("out of date:", ", ".join(stale), "- run python tools/make_manifest.py")
            return 1
        print(f"manifest ok ({len(files)} files)")
        return 0
    man_p.write_bytes(man_text.encode("utf-8"))
    sums_p.write_bytes(sums_text.encode("utf-8"))
    print(f"wrote MANIFEST.json and SHA256SUMS ({len(files)} files)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
