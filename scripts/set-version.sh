#!/usr/bin/env bash
# Bump the Sondakit version in every place that carries it.
# Usage: scripts/set-version.sh X.Y.Z
set -euo pipefail
cd "$(dirname "$0")/.."

VERSION="${1:-}"
if ! echo "$VERSION" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
  echo "Usage: $0 X.Y.Z   (semver without the v prefix)" >&2
  exit 1
fi

# Cargo workspace version (first version = line is [workspace.package])
python3 - "$VERSION" <<'PY'
import json, pathlib, re, sys
version = sys.argv[1]

cargo = pathlib.Path("Cargo.toml")
text = cargo.read_text()
text, n = re.subn(r'^version = "[^"]+"', f'version = "{version}"', text, count=1, flags=re.M)
assert n == 1, "workspace version not found in Cargo.toml"
cargo.write_text(text)

for path in ("apps/app/src-tauri/tauri.conf.json", "apps/app/package.json"):
    data = json.loads(pathlib.Path(path).read_text())
    data["version"] = version
    pathlib.Path(path).write_text(json.dumps(data, indent=2) + "\n")

lock = pathlib.Path("apps/app/package-lock.json")
data = json.loads(lock.read_text())
data["version"] = version
if "" in data.get("packages", {}):
    data["packages"][""]["version"] = version
lock.write_text(json.dumps(data, indent=2) + "\n")
PY

echo "Version set to $VERSION in Cargo.toml, tauri.conf.json, package.json, package-lock.json"
echo "Next: add a CHANGELOG.md section '## v$VERSION — ...', commit, then:"
echo "  git tag v$VERSION && git push origin main v$VERSION"
echo "or run the 'Sondakit Release' workflow manually with version $VERSION."
