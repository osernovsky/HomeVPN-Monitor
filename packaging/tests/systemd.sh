#!/usr/bin/env bash
# Run only on a disposable container host. The Ubuntu guest has no network.
set -euo pipefail

if [[ $# != 8 ]]; then
    echo "Usage: $0 INITIAL_ARCHIVE UPDATE_ARCHIVE XRAY_BINARY PROBE_TEST_BINARY PUBLISHED_V040_ARCHIVE INSTALLER XRAY_ARCHIVE PUBLISHED_V041_ARCHIVE" >&2
    exit 2
fi
scripts=$(cd -- "$(dirname -- "$0")" && pwd)
scratch=$(mktemp -d)
container=
cleanup() {
    status=$?
    if [[ -n $container ]]; then
        if [[ $status != 0 ]]; then
            docker logs "$container" || true
            docker exec "$container" journalctl --no-pager -n 100 || true
        fi
        docker rm -f "$container" > /dev/null || true
    fi
    rm -rf -- "$scratch"
}
trap cleanup EXIT
mkdir "$scratch"/{initial,update,published,previous}
tar -xf "$1" --strip-components=1 -C "$scratch/initial"
tar -xf "$2" --strip-components=1 -C "$scratch/update"
install -m 0755 "$3" "$scratch/xray"
install -m 0755 "$4" "$scratch/probe-integration.test"
tar -xf "$5" --strip-components=1 -C "$scratch/published"
tar -xf "$8" --strip-components=1 -C "$scratch/previous"
cp "$scripts"/{fixture,lifecycle,admin_security,installer}.py "$scratch/"
install -m 0644 "$scripts/../install-archive.py" "$scratch/"
install -m 0755 "$6" "$scratch/installer.sh"
mkdir -m 0755 "$scratch/downloads"
install -m 0644 "$1" "$7" "$scratch/downloads/"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Synthetic loopback' \
    -addext 'subjectAltName=IP:11.0.0.2,DNS:node.fixture.invalid' -keyout "$scratch/key.pem" -out "$scratch/cert.pem"
chmod 0755 "$scratch"
chmod 0644 "$scratch/cert.pem"
docker build --tag homevpn-ubuntu-systemd --file "$scripts/Dockerfile" "$scripts"
wait_for_systemd() {
    for attempt in {1..45}; do
        if docker exec "$container" systemctl is-active --quiet multi-user.target; then
            return
        fi
        sleep 1
    done
    echo "systemd failed to reach multi-user.target" >&2
    return 1
}
start_guest() {
    container=$(docker create --privileged --cgroupns=private --network none \
        --tmpfs /run --tmpfs /run/lock --tmpfs /tmp --env container=docker homevpn-ubuntu-systemd)
    docker cp "$scratch" "$container:/fixture"
    docker start "$container"
    wait_for_systemd
    docker exec "$container" chown -R root:root /fixture
    docker exec "$container" chmod 0755 /fixture
}
for mode in fresh update; do
    start_guest
    docker exec "$container" python3 /fixture/installer.py "$mode"
    docker rm -f "$container" >/dev/null
    container=
done
start_guest
docker exec "$container" python3 /fixture/admin_security.py
docker exec "$container" python3 /fixture/lifecycle.py exercise
docker stop --time 45 "$container"
docker start "$container"
wait_for_systemd
docker exec "$container" python3 /fixture/lifecycle.py after-boot
