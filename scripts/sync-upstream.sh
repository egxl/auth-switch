#!/usr/bin/env bash
set -euo pipefail

FORMAT="${1:-md}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
SOURCES_FILE="${SCRIPT_DIR}/../upstream/sources.toml"

python3 - "$SOURCES_FILE" "$FORMAT" <<'PY'
import json, os, re, sys, urllib.request

sources_path, fmt = sys.argv[1], sys.argv[2]
raw = open(sources_path, "r", encoding="utf-8").read()

headers = {"Accept": "application/vnd.github+json", "User-Agent": "auth-switch-sync"}
token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
if token:
    headers["Authorization"] = f"Bearer {token}"

def gh_get(url):
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.loads(resp.read().decode("utf-8"))

sections = re.findall(r'(?ms)^\[([a-zA-Z0-9_-]+)\]\s*\n(.*?)(?=^\[|\Z)', raw)
entries = []
for name, body in sections:
    m_repo = re.search(r'repo\s*=\s*"([^"]+)"', body)
    if not m_repo:
        continue
    repo = m_repo.group(1)
    branch = (re.search(r'branch\s*=\s*"([^"]+)"', body) or [None, "main"])[1]
    tag = (re.search(r'release_tag\s*=\s*"([^"]+)"', body) or [None, ""])[1]
    sha = (re.search(r'synced_sha\s*=\s*"([^"]+)"', body) or [None, ""])[1]

    comp = gh_get(f"https://api.github.com/repos/{repo}/compare/{sha}...{branch}")
    latest = gh_get(f"https://api.github.com/repos/{repo}/releases/latest")
    entries.append({
        "name": name,
        "repo": repo,
        "synced_sha": sha,
        "head_sha": comp["commits"][-1]["sha"] if comp.get("commits") else sha,
        "synced_tag": tag,
        "latest_tag": latest.get("tag_name", ""),
        "ahead_by": comp.get("ahead_by", 0),
        "changed_files": [f["filename"] for f in comp.get("files", [])],
    })

if fmt == "--format=json" or fmt == "json":
    print(json.dumps(entries, indent=2))
else:
    print("# Upstream Sync Report\n")
    for e in entries:
        print(f"## {e['name']} ({e['repo']})")
        print(f"- Synced: `{e['synced_sha']}` ({e['synced_tag']})")
        print(f"- Upstream HEAD: `{e['head_sha']}` ({e['latest_tag']})")
        print(f"- Commits ahead: **{e['ahead_by']}**")
        if e["changed_files"]:
            print("- Changed files:")
            for f in e["changed_files"]:
                print(f"  - `{f}`")
        print()
PY
