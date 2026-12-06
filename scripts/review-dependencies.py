#!/usr/bin/env python3
"""Fetch and inspect locked artifacts as inert data. Never runs package code."""
import base64
import concurrent.futures
import hashlib
import io
import json
from pathlib import Path, PurePosixPath
import re
import tarfile
import urllib.request

ROOT = Path(__file__).resolve().parent.parent
DEST = ROOT / ".local" / "review" / "dependencies"
DEST.mkdir(parents=True, exist_ok=True)
lock = (ROOT / "pnpm-lock.yaml").read_text().split("\npackages:\n", 1)[1].split("\nsnapshots:", 1)[0]
entries = re.findall(r"^  '?([^'\n]+?)'?:\n    resolution: \{integrity: ([^}]+)\}", lock, re.M)
PATTERNS = {
    "privilege_persistence": r"\bsudo\b|LaunchAgents|crontab|authorized_keys|\.bashrc|\.zshrc",
    "credential_env": r"process\.env\.[A-Z_]*(?:TOKEN|SECRET|PASSWORD|KEY)",
    "execution": r"\b(?:execSync|spawnSync|spawn|execFile|eval)\s*\(",
    "filesystem_delete": r"\b(?:rmSync|rmdirSync|unlinkSync|rimraf)\s*\(",
    "network": r"https?://[^\s\"'`<>\\)]+",
    "instruction": r"ignore previous instructions|system prompt|exfiltrat",
}


def inspect(entry):
    key, integrity = entry
    name, version = key.rsplit("@", 1)
    if "-" in version:
        raise RuntimeError(f"Prerelease dependency forbidden: {key}")
    folder = DEST / hashlib.sha256(key.encode()).hexdigest()[:20]
    folder.mkdir(exist_ok=True)
    meta_path = folder / "metadata.json"
    if not meta_path.exists():
        with urllib.request.urlopen("https://registry.npmjs.org/" + name + "/" + version, timeout=60) as r:
            meta_path.write_bytes(r.read())
    meta = json.loads(meta_path.read_bytes())
    url = meta["dist"]["tarball"]
    if not url.startswith("https://registry.npmjs.org/"):
        raise RuntimeError("Unexpected tarball host: " + key)
    artifact = folder / "artifact.tgz"
    if not artifact.exists():
        with urllib.request.urlopen(url, timeout=120) as r:
            artifact.write_bytes(r.read())
    data = artifact.read_bytes()
    algorithm, expected = integrity.split("-", 1)
    if base64.b64encode(hashlib.new(algorithm, data).digest()).decode() != expected:
        raise RuntimeError("Integrity mismatch: " + key)
    files, findings, manifests, binaries = [], [], [], []
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        total = 0
        for member in tar:
            path = PurePosixPath(member.name)
            if path.is_absolute() or ".." in path.parts or member.issym() or member.islnk():
                raise RuntimeError("Unsafe tar member: " + key + " " + member.name)
            if not member.isfile():
                continue
            total += member.size
            if total > 300 * 1024 * 1024:
                raise RuntimeError("Archive too large: " + key)
            content = tar.extractfile(member).read()
            files.append({"path": member.name, "sha256": hashlib.sha256(content).hexdigest(), "bytes": len(content)})
            if path.name == "package.json":
                try:
                    p = json.loads(content)
                    manifests.append({"path": member.name, "scripts": p.get("scripts", {}), "dependencies": p.get("dependencies", {}), "optionalDependencies": p.get("optionalDependencies", {})})
                except (ValueError, UnicodeError):
                    pass
            if b"\x00" in content[:2048]:
                binaries.append(member.name)
                continue
            text = content.decode("utf8", errors="replace")
            hits = {kind: sorted(set(re.findall(pattern, text)))[:60] for kind, pattern in PATTERNS.items()}
            hits = {kind: values for kind, values in hits.items() if values}
            if hits:
                findings.append({"path": member.name, "findings": hits})
    result = {"package": key, "integrity": integrity, "gitHead": meta.get("gitHead"), "repository": meta.get("repository"), "maintainers": meta.get("maintainers"), "files": files, "manifests": manifests, "binaries": binaries, "findings": findings}
    (folder / "review.json").write_text(json.dumps(result, indent=2))
    return result


with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
    results = list(executor.map(inspect, entries))
summary = [{"package": r["package"], "integrity": r["integrity"], "gitHead": r["gitHead"], "repository": r["repository"], "files": len(r["files"]), "binaries": r["binaries"], "hooks": [{"path": p["path"], "hooks": {k: v for k, v in p["scripts"].items() if k in ("preinstall", "install", "postinstall", "prepare")}} for p in r["manifests"] if any(k in p["scripts"] for k in ("preinstall", "install", "postinstall", "prepare"))], "sensitive_findings": [f for f in r["findings"] if any(k in f["findings"] for k in ("privilege_persistence", "credential_env", "instruction"))]} for r in results]
(DEST.parent / "dependency-summary.json").write_text(json.dumps(summary, indent=2))
print(json.dumps({"artifacts": len(results), "files_read": sum(len(r["files"]) for r in results), "packages_with_hooks": [r["package"] for r in summary if r["hooks"]], "packages_with_binary": [r["package"] for r in summary if r["binaries"]]}, indent=2))
print("Review output: .local/review/dependency-summary.json (not installation approval)")
