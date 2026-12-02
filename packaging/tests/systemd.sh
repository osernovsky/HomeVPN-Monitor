#!/usr/bin/env bash
# Run only on a disposable container host. The Ubuntu guest has no network.
set -euo pipefail

if [[ $# != 5 ]]; then
    echo "Usage: $0 INITIAL_ARCHIVE UPDATE_ARCHIVE XRAY_BINARY PROBE_TEST_BINARY PUBLISHED_V040_ARCHIVE" >&2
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
mkdir "$scratch"/{initial,update,published}
tar -xf "$1" --strip-components=1 -C "$scratch/initial"
tar -xf "$2" --strip-components=1 -C "$scratch/update"
install -m 0755 "$3" "$scratch/xray"
install -m 0755 "$4" "$scratch/probe-integration.test"
tar -xf "$5" --strip-components=1 -C "$scratch/published"
cp "$scripts"/{fixture,lifecycle,admin_security}.py "$scratch/"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=Synthetic loopback' \
    -addext 'subjectAltName=IP:11.0.0.2,DNS:node.fixture.invalid' -keyout "$scratch/key.pem" -out "$scratch/cert.pem"
chmod 0755 "$scratch"
chmod 0644 "$scratch/cert.pem"
docker build --tag homevpn-ubuntu-systemd --file "$scripts/Dockerfile" "$scripts"
container=$(docker create --privileged --cgroupns=private --network none \
    --tmpfs /run --tmpfs /run/lock --tmpfs /tmp --env container=docker homevpn-ubuntu-systemd)
docker cp "$scratch" "$container:/fixture"
docker start "$container"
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
wait_for_systemd
# Model an archive prepared by the target administrator.
docker exec "$container" chown -R root:root /fixture
docker exec "$container" chmod 0755 /fixture
docker exec "$container" python3 /fixture/admin_security.py
docker exec "$container" python3 /fixture/lifecycle.py exercise
docker stop --time 45 "$container"
docker start "$container"
wait_for_systemd
docker exec "$container" python3 /fixture/lifecycle.py after-boot
