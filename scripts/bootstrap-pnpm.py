#!/usr/bin/env python3
"""Materialize the already-reviewed immutable pnpm artifact, without package hooks."""
import base64
import hashlib
import io
from pathlib import Path, PurePosixPath
import tarfile
import urllib.request
url = "https://registry.npmjs.org/pnpm/-/pnpm-10.34.9.tgz"
expected = "9JtajqD97bRLs8DB1ldQkqU8KVDZW3rRXfEfF5dId6LeOgHAfpNOmyjOcW5RwJqUlixzBtCb4uHksYqMh2L9Mg=="
data = urllib.request.urlopen(url, timeout=120).read()
if base64.b64encode(hashlib.sha512(data).digest()).decode() != expected:
    raise RuntimeError("pnpm integrity mismatch; nothing executed")
root = Path(__file__).resolve().parent.parent / ".local" / "review" / "pnpm"
with tarfile.open(fileobj=io.BytesIO(data)) as tar:
    for member in tar:
        path = PurePosixPath(member.name)
        if not member.name.startswith("package/") or path.is_absolute() or ".." in path.parts or member.issym() or member.islnk():
            raise RuntimeError("Unsafe pnpm tar member")
        if member.isfile():
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(tar.extractfile(member).read())
print("Pinned reviewed pnpm 10.34.9 available locally. No global install or hooks.")
