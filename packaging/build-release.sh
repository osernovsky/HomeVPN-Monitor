#!/usr/bin/env bash
# Собирает выпуск из одного коммита, включая установщик с закреплёнными суммами.
set -euo pipefail
export LC_ALL=C TZ=UTC
umask 022
if [[ $# != 2 ]]; then
    printf 'Использование: %s КОММИТ НОВЫЙ_КАТАЛОГ\n' "$0" >&2
    exit 2
fi
commit=$(git rev-parse --verify "$1^{commit}")
version=$(git show "$commit:internal/buildinfo/VERSION")
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
[[ ! -e $2 && ! -L $2 ]] || { printf 'Нужен новый каталог выпуска.\n' >&2; exit 1; }
parent=$(realpath -- "$(dirname -- "$2")")
output="$parent/$(basename -- "$2")"
work=$(mktemp -d "$parent/.homevpn-release.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
git show "$commit:packaging/build-linux.sh" > "$work/build-linux.sh"
for arch in amd64 arm64; do
    bash "$work/build-linux.sh" "$commit" "$arch" "$work"
done

git show "$commit:packaging/install.sh.in" > "$work/template"
git show "$commit:packaging/install-archive.py" > "$work/validator"
git show "$commit:docs/INSTALL.md" > "$work/INSTALL.md"
git show "$commit:docs/RELEASE-$version.md" > "$work/RELEASE-$version.md"
python3 -I - "$work" "$version" "$commit" <<'PY'
import re
import sys
from pathlib import Path

directory, version, commit = Path(sys.argv[1]), *sys.argv[2:]
names = [f"homevpn-monitor-{version}-linux-{arch}.tar.gz" for arch in ("amd64", "arm64")]
values = {"VERSION": version, "COMMIT": commit, "ARCHIVE_VALIDATOR": (directory / "validator").read_text().rstrip()}
for key, name in zip(("AMD64_SHA", "ARM64_SHA"), names):
    digest, filename = (directory / (name + ".sha256")).read_text().split()
    if not re.fullmatch("[0-9a-f]{64}", digest) or filename != name:
        sys.exit("Некорректная контрольная сумма сборки.")
    values[key] = digest
template = (directory / "template").read_text()
result = re.sub(r"@([A-Z0-9_]+)@", lambda match: values[match[1]], template)
script = directory / f"install-homevpn-{version}.sh"
script.write_text(result)
script.chmod(0o755)
PY
(
    cd "$work"
    bash -n "install-homevpn-$version.sh"
    sha256sum -- "install-homevpn-$version.sh" > "install-homevpn-$version.sh.sha256"
    cat "homevpn-monitor-$version-linux-amd64.tar.gz.sha256" \
        "homevpn-monitor-$version-linux-arm64.tar.gz.sha256" "install-homevpn-$version.sh.sha256" > SHA256SUMS
    sha256sum --check --strict SHA256SUMS
    rm -- template validator build-linux.sh
)
mv -T --no-clobber "$work" "$output"
[[ ! -e $work ]]
