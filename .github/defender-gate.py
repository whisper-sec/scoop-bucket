#!/usr/bin/env python3
"""defender-gate.py - the bucket's Excavator moves only to a release that Microsoft Defender has read CLEAN.

    python defender-gate.py --manifest bucket/whisper.json [--repo whisper-sec/whisper-cli]
    python defender-gate.py --selftest

Every Windows artifact of a release is scanned by Microsoft Defender before a Windows channel moves to it. When
the scan reads CLEAN, its record is attached to the release as defender-clean.json:

    {"schema": "defender-clean/1", "version": "X.Y.Z", "verdict": "CLEAN", "scanned_at": "...",
     "defender_signatures": "...", "artifacts": {"whisper-windows-amd64.exe": "<sha256>", ...}}

The manifest's checkver reads its version FROM that record, on the latest release:

    "checkver": {"url": "https://github.com/<repo>/releases/latest/download/defender-clean.json", "jsonpath": "$.version"}

so the Excavator can only ever find a version Defender has recorded, even when a newer release is published between
this gate and the Excavator's own read (that read then fails, and nothing moves). A manifest whose checkver is
anything else is refused, since the gate alone could not close that window.

This runs before the Excavator. It reads the version the Excavator would move to (the repository's latest
release), and answers on GITHUB_OUTPUT with `clean=true` only when that release carries a record for that version,
with the verdict CLEAN, naming every Windows asset the manifest's autoupdate downloads with the sha256 the release's
checksums.txt publishes for it. Otherwise `clean=false`, and one line says why:

  - the manifest is already on that version: nothing to move;
  - the release carries no record yet: the scan has not read it CLEAN, so the manifest stays where it is and the
    next scheduled run looks again (exit 0: waiting is the gate working);
  - a record that does not match (another version, a verdict that is not CLEAN, an asset it does not name, a
    digest that differs from checksums.txt, a record that does not parse): exit 1, a red run for a person to read,
    since a record that contradicts the release it sits on is never a reason to move;
  - the release cannot be read: exit 1, never a silent skip.

Stdlib only. Exit 0 with clean=true|false, 1 refused or unreadable, 2 bad usage.
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request

API = "https://api.github.com"
RECORD = "defender-clean.json"
SCHEMA = "defender-clean/1"


def windows_assets(manifest, version):
    """The asset names the manifest's autoupdate downloads for this version."""
    names = []
    for arch in ((manifest.get("autoupdate") or {}).get("architecture") or {}).values():
        url = str((arch or {}).get("url") or "").replace("$version", version).split("#", 1)[0]
        if url:
            names.append(url.rsplit("/", 1)[-1])
    return sorted(set(names))


def parse_checksums(text):
    out = {}
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
            out[parts[1].lstrip("*")] = parts[0]
    return out


def checkver_for(repo):
    return {"url": f"https://github.com/{repo}/releases/latest/download/{RECORD}", "jsonpath": "$.version"}


def decide(manifest, tag, record_text, checksums_text, repo="whisper-sec/whisper-cli"):
    """('move'|'wait'|'stay'|'refuse', why). record_text None: the release carries no record."""
    version = tag[1:] if tag.startswith("v") else tag
    if manifest.get("checkver") != checkver_for(repo):
        return "refuse", (f"the manifest's checkver is {manifest.get('checkver')!r}, not {checkver_for(repo)!r}: the "
                          "excavator would find versions no Defender record names")
    if not re.fullmatch(r"\d+\.\d+\.\d+", version):
        return "refuse", f"the latest release is tagged {tag!r}, not vX.Y.Z"
    if manifest.get("version") == version:
        return "stay", f"the manifest is already on {version}; nothing to move"
    if record_text is None:
        return "wait", (f"v{version} carries no {RECORD}: Defender has not read it CLEAN yet, so the manifest stays on "
                        f"{manifest.get('version')} and the next run looks again")
    try:
        rec = json.loads(record_text)
    except ValueError as e:
        return "refuse", f"v{version}'s {RECORD} does not parse: {e}"
    if not isinstance(rec, dict) or rec.get("schema") != SCHEMA:
        return "refuse", f"v{version}'s {RECORD} is not a {SCHEMA} record"
    if rec.get("version") != version:
        return "refuse", f"v{version}'s {RECORD} is a record for {rec.get('version')!r}"
    if rec.get("verdict") != "CLEAN":
        return "refuse", f"v{version}'s {RECORD} says {rec.get('verdict')!r}, not CLEAN"
    sums = parse_checksums(checksums_text or "")
    arts = rec.get("artifacts") if isinstance(rec.get("artifacts"), dict) else {}
    wanted = windows_assets(manifest, version)
    if not wanted:
        return "refuse", "the manifest's autoupdate names no asset, so there is nothing the record could cover"
    for name in wanted:
        if name not in sums:
            return "refuse", f"v{version}'s checksums.txt lists no {name}"
        if name not in arts:
            return "refuse", f"v{version}'s {RECORD} does not name {name}: it was not scanned"
        if arts[name] != sums[name]:
            return "refuse", (f"v{version}'s {RECORD} scanned {name} at {arts[name][:16]}, but checksums.txt "
                              f"publishes {sums[name][:16]}: the scanned bytes are not the released ones")
    return "move", f"v{version}: Defender read {', '.join(wanted)} CLEAN ({rec.get('scanned_at', 'time not given')})"


def _get(url, token, accept="application/vnd.github+json"):
    req = urllib.request.Request(url, headers={"Accept": accept, "User-Agent": "scoop-bucket-defender-gate"})
    if token:
        req.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8")


def run(manifest_path, repo, token, out_path):
    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)
    try:
        rel = json.loads(_get(f"{API}/repos/{repo}/releases/latest", token))
        assets = {a.get("name"): a.get("browser_download_url") for a in rel.get("assets") or []}
        record = _get(assets[RECORD], token, "application/octet-stream") if RECORD in assets else None
        sums = _get(assets["checksums.txt"], token, "application/octet-stream") if "checksums.txt" in assets else ""
    except (urllib.error.URLError, OSError, ValueError, KeyError) as e:
        print(f"defender-gate: could not read {repo}'s latest release ({e}); not moving")
        verdict, why = "refuse", "unreadable"
    else:
        verdict, why = decide(manifest, str(rel.get("tag_name") or ""), record, sums, repo)
        print(f"defender-gate: {verdict.upper()}: {why}")
    if out_path:
        with open(out_path, "a", encoding="utf-8") as fh:
            fh.write(f"clean={'true' if verdict == 'move' else 'false'}\n")
    return 1 if verdict == "refuse" else 0


def selftest():
    sha_a, sha_b = "a" * 64, "b" * 64
    man = {"version": "1.0.0", "checkver": checkver_for("whisper-sec/whisper-cli"), "autoupdate": {"architecture": {
        "64bit": {"url": "https://example.invalid/download/v$version/whisper-windows-amd64.exe#/whisper.exe"},
        "arm64": {"url": "https://example.invalid/download/v$version/whisper-windows-arm64.exe#/whisper.exe"}}}}
    sums = f"{sha_a}  whisper-windows-amd64.exe\n{sha_b} *whisper-windows-arm64.exe\n{'c' * 64}  whisper-linux-amd64\n"

    def rec(**kw):
        r = {"schema": SCHEMA, "version": "1.1.0", "verdict": "CLEAN", "scanned_at": "2026-12-15T00:00:00Z",
             "artifacts": {"whisper-windows-amd64.exe": sha_a, "whisper-windows-arm64.exe": sha_b}}
        r.update(kw)
        return json.dumps(r)
    cases = [
        ("a CLEAN record naming every asset at its published digest moves", "v1.1.0", rec(), "move"),
        ("no record yet waits, quietly", "v1.1.0", None, "wait"),
        ("the manifest already on the version stays", "v1.0.0", rec(version="1.0.0"), "stay"),
        ("a record for another version is refused", "v1.1.0", rec(version="1.0.9"), "refuse"),
        ("a verdict that is not CLEAN is refused", "v1.1.0", rec(verdict="BLOCK"), "refuse"),
        ("a record missing an asset is refused", "v1.1.0",
         rec(artifacts={"whisper-windows-amd64.exe": sha_a}), "refuse"),
        ("a scanned digest that is not the published one is refused", "v1.1.0",
         rec(artifacts={"whisper-windows-amd64.exe": sha_a, "whisper-windows-arm64.exe": sha_a}), "refuse"),
        ("a record that does not parse is refused", "v1.1.0", "{not json", "refuse"),
        ("another schema is refused", "v1.1.0", rec(schema="other/1"), "refuse"),
        ("a tag that is not vX.Y.Z is refused", "nightly", rec(), "refuse"),
    ]
    fails = 0
    for name, tag, record, want in cases:
        got, why = decide(man, tag, record, sums)
        ok = got == want
        fails += not ok
        print(("ok    " if ok else "FAIL  ") + name + ("" if ok else f" (got {got}: {why})"))
    got, _ = decide(dict(man, checkver={"github": "https://github.com/whisper-sec/whisper-cli"}), "v1.1.0", rec(), sums)
    ok = got == "refuse"
    fails += not ok
    print(("ok    " if ok else "FAIL  ") + "a manifest whose checkver reads the latest tag, not the record, is refused")
    got, _ = decide(man, "v1.1.0", rec(), sums.replace("whisper-windows-arm64.exe", "whisper-windows-arm64.zip"))
    ok = got == "refuse"
    fails += not ok
    print(("ok    " if ok else "FAIL  ") + "an asset checksums.txt does not list is refused")
    ok = windows_assets(man, "2.0.0") == ["whisper-windows-amd64.exe", "whisper-windows-arm64.exe"]
    fails += not ok
    print(("ok    " if ok else "FAIL  ") + "the assets come from the manifest's autoupdate, fragment dropped")
    print("== defender-gate selftest " + ("passed" if not fails else "FAILED"))
    return 1 if fails else 0


def main(argv):
    if argv[1:] == ["--selftest"]:
        return selftest()
    p = argparse.ArgumentParser(prog="defender-gate.py")
    p.add_argument("--manifest", required=True)
    p.add_argument("--repo", default="whisper-sec/whisper-cli")
    try:
        a = p.parse_args(argv[1:])
    except SystemExit:
        return 2
    return run(a.manifest, a.repo, os.environ.get("GITHUB_TOKEN", ""), os.environ.get("GITHUB_OUTPUT", ""))


if __name__ == "__main__":
    sys.exit(main(sys.argv))
