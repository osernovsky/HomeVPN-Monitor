#!/usr/bin/env bash
# Build an archive from committed sources using the Go version used by CI.
set -euo pipefail

if [[ $# != 3 || ( $2 != amd64 && $2 != arm64 ) ]]; then
    echo "Usage: $0 REVISION amd64|arm64 OUTPUT_DIRECTORY" >&2
    exit 2
fi

export GOENV=off GOWORK=off GOFLAGS='' GOTOOLCHAIN=local
export GOOS=linux GOARCH="$2" CGO_ENABLED=0 GOAMD64=v1 GOARM64=v8.0 LC_ALL=C TZ=UTC
umask 022
[[ $(uname -s) == Linux && $(go env GOVERSION) == go1.27.4 ]]
commit=$(git rev-parse --verify "$1^{commit}")
epoch=$(git show -s --format=%ct "$commit")
mkdir -p -- "$3"
output=$(realpath -- "$3")
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/source"
git archive "$commit" | tar -xf - -C "$work/source"
cd "$work/source"
version=$(cat internal/buildinfo/VERSION)
[[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]
name="homevpn-monitor-${version}-linux-${GOARCH}"
release="$work/$name"
mkdir -p "$release/bin" "$release/licenses/Go" "$release/systemd"

go mod verify
go build -mod=readonly -trimpath -buildvcs=false \
    -ldflags "-buildid= -X github.com/osernovsky/HomeVPN-Monitor/internal/buildinfo.Commit=$commit" \
    -o "$release/bin/" ./cmd/...

cp LICENSE "$release/LICENSE"
cp "$(go env GOROOT)/"{LICENSE,PATENTS} "$release/licenses/Go/"
# Collect notices for the modules and vendored Go packages actually linked into the CLIs.
go list -mod=readonly -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/... |
    sort -u > "$work/modules"
printf 'Go %s\n' "$(go env GOVERSION)" > "$release/DEPENDENCIES"
while read -r module version_used dir; do
    [[ -n $module ]] || continue
    printf '%s %s\n' "$module" "$version_used" >> "$release/DEPENDENCIES"
    destination="$release/licenses/$module"
    mkdir -p "$destination"
    find "$dir" -maxdepth 1 -type f \( -iname 'license*' -o -iname 'copying*' -o -iname 'notice*' -o -iname 'copyright*' -o -iname 'unlicense*' \) \
        -exec cp -- '{}' "$destination/" \;
    test -n "$(ls -A "$destination")"
done < "$work/modules"
goroot=$(go env GOROOT)
go list -mod=readonly -deps -f '{{.Dir}}' ./cmd/... | sort -u | while IFS= read -r dir; do
    [[ $dir == "$goroot/src/vendor/"* ]] || continue
    while [[ $dir == "$goroot/src/vendor/"* ]]; do
        for notice in "$dir"/{LICENSE*,COPYING*,NOTICE*,PATENTS*}; do
            [[ -f $notice ]] || continue
            destination="$release/licenses/Go/${dir#"$goroot/src/"}"
            mkdir -p "$destination"
            cp -- "$notice" "$destination/"
        done
        dir=$(dirname "$dir")
    done
done
install -m 0755 packaging/homevpn-admin.py "$release/homevpn-admin"
cp packaging/systemd/*.service "$release/systemd/"
cp packaging/homevpn.env "$release/homevpn.env"
cp docs/INSTALL.md "$release/"
cp "docs/RELEASE-$version.md" "$release/RELEASE.md"
printf '%s\n%s\n%s\n' "$version" "$commit" "$GOARCH" > "$release/BUILD"
tar --sort=name --format=ustar --mtime="@$epoch" --owner=0 --group=0 --numeric-owner \
    --mode='u+rwX,go+rX,go-w' -cf - -C "$work" "$name" | gzip -n > "$work/$name.tar.gz"
mv -- "$work/$name.tar.gz" "$output/"
(cd "$output" && sha256sum -- "$name.tar.gz" > "$name.tar.gz.sha256")
