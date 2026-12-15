#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
sdk=${DOTNET_EXE:-dotnet}
output=${1:-artifacts/windows-x64-unsigned}
mkdir -p "$output"
output=$(realpath "$output")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT

# Pin the complete, redistributable win-x64 browser archive from the release inputs.
browser_zip=${CLAUDIUM_CHROMIUM_ZIP:?Set CLAUDIUM_CHROMIUM_ZIP to the verified Chromium archive}
browser_sha=${CLAUDIUM_CHROMIUM_SHA256:?Set CLAUDIUM_CHROMIUM_SHA256 from the trusted release inputs}
browser_version=${CLAUDIUM_CHROMIUM_VERSION:?Set CLAUDIUM_CHROMIUM_VERSION from the trusted release inputs}
browser_source=${CLAUDIUM_CHROMIUM_SOURCE:?Set CLAUDIUM_CHROMIUM_SOURCE to the reviewed HTTPS archive URL}
[[ $browser_sha =~ ^[0-9A-Fa-f]{64}$ ]]
[[ $browser_version =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]
if (( 10#${browser_version%%.*} < 130 )); then
    echo "Claudium requires a reviewed Chromium version 130 or newer." >&2
    exit 1
fi
[[ $browser_source =~ ^https://[^/@?#[:space:]]+/[^?#[:space:]]+$ ]]
cp -- "$browser_zip" "$work/source.zip"
browser_zip="$work/source.zip"
[[ $(sha256sum < "$browser_zip") == "${browser_sha,,}  -" ]]
mkdir "$work/browser"
python - "$browser_zip" "$work/browser" <<'PYTHON'
from pathlib import Path
import re
import shutil
import stat
import struct
import sys
import zipfile

archive, destination = map(Path, sys.argv[1:])
with zipfile.ZipFile(archive) as source:
    files = [entry for entry in source.infolist() if not entry.is_dir()]
    names = {entry.filename for entry in files}
    roots = {entry.filename.split("/", 1)[0] for entry in files}
    prefix = ""
    if "chrome.exe" not in names and len(roots) == 1:
        root = next(iter(roots))
        if re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", root) and f"{root}/chrome.exe" in names:
            prefix = f"{root}/"
    for entry in files:
        name = entry.filename.removeprefix(prefix)
        parts = name.split("/")
        if (not entry.filename.startswith(prefix)
                or stat.S_ISLNK(entry.external_attr >> 16)
                or (name != "First Run" and
                    any(not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", part) for part in parts))):
            raise SystemExit(f"Invalid Chromium ZIP entry: {entry.filename!r}")
        target = destination.joinpath(*parts)
        target.parent.mkdir(parents=True, exist_ok=True)
        with source.open(entry) as data, target.open("xb") as output:
            shutil.copyfileobj(data, output)
    for required in ("chrome.exe", "chrome.dll", "icudtl.dat", "resources.pak", "locales/en-US.pak"):
        if not (destination / required).is_file():
            raise SystemExit(f"Incomplete Chromium ZIP: missing {required}")
    for binary in ("chrome.exe", "chrome.dll"):
        with (destination / binary).open("rb") as image:
            header = image.read(64)
            if len(header) != 64 or header[:2] != b"MZ":
                raise SystemExit(f"Invalid PE image: {binary}")
            image.seek(struct.unpack_from("<I", header, 60)[0])
            if image.read(6) != b"PE\0\0\x64\x86":
                raise SystemExit(f"Expected Windows x64: {binary}")
PYTHON

if [[ -n ${CLAUDIUM_CHROMIUM_NOTICES_DIR:-} ]]; then
    for notice in Chromium.LICENSE.txt Chromium.Credits.html Chromium.SOURCE.txt; do
        [[ -s "$CLAUDIUM_CHROMIUM_NOTICES_DIR/$notice" && ! -e "$work/browser/$notice" ]]
        cp -- "$CLAUDIUM_CHROMIUM_NOTICES_DIR/$notice" "$work/browser/$notice"
    done
fi

publish() {
    "$sdk" publish "$1" -c Release -r win-x64 --self-contained true \
        --output "$2" --nologo "${@:3}"
}

publish src/BrowserGuard.App "$work/app" "${@:2}"
cp -- LICENSE "$work/app/LICENSE.Claudium.txt"
publish src/BrowserGuard.FirewallBroker "$work/broker" "${@:2}"
publish src/BrowserGuard.ProductSetup "$work/engine" "${@:2}"

pack() {
    python - "$@" <<'PY'
from pathlib import Path
import sys
import zipfile

source, target = map(Path, sys.argv[1:])
with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
    for file in sorted(source.rglob("*")):
        if file.is_file() and file.suffix != ".pdb":
            archive.write(file, file.relative_to(source).as_posix())
with zipfile.ZipFile(target) as archive:
    if archive.testzip() is not None:
        raise SystemExit("Invalid ZIP")
PY
}

bootstrap() {
    (
        cd "$work/bootstrap"
        GOOS=windows GOARCH=amd64 CGO_ENABLED=0 GO111MODULE=off GOPROXY=off \
            go build -trimpath -ldflags "-s -w -H=windowsgui -X main.action=$1" -o "$2" bootstrap.go
    )
}

mkdir "$work/bootstrap"
cp packaging/windows/bootstrap.go "$work/bootstrap/"
pack "$work/engine" "$work/bootstrap/payload.zip"
bootstrap uninstall "$work/engine/Claudium.Remove.exe"
pack "$work/app" "$work/engine/app.zip"
pack "$work/broker" "$work/engine/broker.zip"
pack "$work/browser" "$work/engine/browser.zip"
python - "$work/engine/chromium-provenance.json" "$browser_version" "$browser_source" "${browser_sha,,}" <<'PYTHON'
import json
from pathlib import Path
import sys

file, version, source, digest = sys.argv[1:]
Path(file).write_text(json.dumps({"Version": version, "Source": source, "Sha256": digest}) + "\n", encoding="utf-8")
PYTHON
pack "$work/engine" "$work/bootstrap/payload.zip"
bootstrap install "$output/Claudium-Setup-win-x64.unsigned.exe"
