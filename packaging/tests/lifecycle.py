"""Assertions for a disposable systemd container with preloaded release archives."""
import contextlib
import json
import sqlite3
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

ROOT = Path("/fixture")
STATE = Path("/var/lib/homevpn-monitor")
DB = STATE / "homevpn.sqlite3"
ENV = Path("/etc/homevpn-monitor/homevpn.env")
CURRENT = Path("/opt/homevpn-monitor/current")
UNITS = ("homevpn-watch.service", "homevpn-web.service")
WEB = "http://127.0.0.1:18080"
TARGET = "https://11.0.0.2:19080"
HOSTS = Path("/etc/hosts")
NODE = "node.fixture.invalid"


def run(*args, **kwargs):
    return subprocess.run(args, check=True, text=True, **kwargs)


def output(*args):
    return run(*args, stdout=subprocess.PIPE).stdout.strip()


def wait_for(get, label, timeout=30):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        try:
            result = get()
            if result:
                return result
        except (OSError, sqlite3.Error, subprocess.CalledProcessError):
            pass
        time.sleep(0.25)
    raise RuntimeError(f"timed out: {label}")


def request(path, data=None, token=None):
    if data is None:
        req = urllib.request.Request(WEB + path)
    else:
        req = urllib.request.Request(WEB + path, data=json.dumps(data).encode(), headers={
            "Origin": WEB, "Content-Type": "application/json", "X-CSRF-Token": token,
        })
    with urllib.request.urlopen(req, timeout=2) as reply:
        assert reply.headers["Cache-Control"] == "no-store"
        return reply.read()


def settings():
    return json.loads(request("/api/settings"))


def observations(path=DB):
    with contextlib.closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute("SELECT id, series_id, checked_at_ns, outcome, latency_ns, error_category FROM measurements ORDER BY id").fetchall()


def successes():
    return sum(row[3] == "success" for row in observations())


def valid_stats():
    with contextlib.closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)) as db:
        return db.execute(
            "SELECT config_id, successes, failures, successful_latency_ns FROM check_series ORDER BY id"
        ).fetchall()


def check_changed_resolution():
    hosts = HOSTS.read_text()
    approved = f"11.0.0.2 {NODE}"
    blocked = f"127.0.0.1 {NODE}"
    assert approved in hosts
    baseline = valid_stats()
    initial_ids = {row[0] for row in observations()}
    try:
        # Keep the actual watcher running. Only the fixture's resolved address changes.
        HOSTS.write_text(hosts.replace(approved, blocked))
        result = wait_for(lambda: next((row for row in observations()
                          if row[0] not in initial_ids and row[5] == "address_blocked"), None),
                          "watcher rejects the synthetic change of resolved address", 75)
        assert result[3:5] == ("infrastructure", None)
        assert valid_stats() == baseline
    finally:
        HOSTS.write_text(hosts)


def unit_pid(unit):
    return int(output("systemctl", "show", unit, "--property=MainPID", "--value"))


def confirm(expected=1):
    monitor = settings()["monitoring"]
    return monitor["state"] == "applied" and monitor["applied"]["parallelism"] == expected


def release_id(directory):
    version, commit, _ = (directory / "BUILD").read_text().splitlines()
    return f"{version}-{commit}"


def install_and_exercise():
    first = ROOT / "initial"
    update = ROOT / "update"
    assert not Path("/usr/bin/go").exists() and not Path("/usr/bin/node").exists()
    assert output("ps", "-p", "1", "-o", "comm=") == "systemd"
    run(first / "homevpn-admin", "install")
    run("systemd-analyze", "verify", *UNITS)
    assert not DB.exists() and STATE.stat().st_mode & 0o777 == 0o700
    assert ENV.stat().st_mode & 0o777 == 0o600
    assert output(CURRENT / "bin/homevpn-watch", "--version") == (
        "HomeVPN Monitor " + release_id(first).replace("-", " (", 1) + ")"
    )

    config = ENV.read_text()
    for before, after in {
        "HOMEVPN_LISTEN=127.0.0.1:8080": "HOMEVPN_LISTEN=127.0.0.1:18080",
        "HOMEVPN_XRAY=/opt/xray-core/v26.11.9/xray": "HOMEVPN_XRAY=/fixture/xray",
        "HOMEVPN_INTERVAL=5m": "HOMEVPN_INTERVAL=1m",
        "HOMEVPN_PARALLEL=3": "HOMEVPN_PARALLEL=1",
        "HOMEVPN_CONTROL_URL=": f"HOMEVPN_CONTROL_URL={TARGET}/control",
        "HOMEVPN_VPN_URL=": f"HOMEVPN_VPN_URL={TARGET}/probe",
    }.items():
        assert before in config
        config = config.replace(before, after)
    ENV.write_text(config)
    for unit in UNITS:
        drop_in = Path("/etc/systemd/system") / (unit + ".d")
        drop_in.mkdir()
        (drop_in / "fixture.conf").write_text(
            "[Unit]\nWants=homevpn-fixture.service\nAfter=homevpn-fixture.service\n"
            "[Service]\nEnvironment=SSL_CERT_FILE=/fixture/cert.pem\n"
        )
    Path("/etc/systemd/system/homevpn-fixture.service").write_text(
        "[Unit]\nDescription=Synthetic loopback targets\n"
        "[Service]\nExecStartPre=/usr/sbin/ip addr replace 11.0.0.2/32 dev lo\n"
        "ExecStart=/usr/bin/python3 /fixture/fixture.py\n"
    )
    run("systemctl", "daemon-reload")
    run("systemctl", "start", "homevpn-fixture.service")
    wait_for(lambda: output("curl", "-fsS", "--cacert", ROOT / "cert.pem", TARGET + "/subscription"),
             "synthetic HTTPS source")
    result = run("runuser", "-u", "homevpn", "--", "env", "SSL_CERT_FILE=/fixture/cert.pem",
                 CURRENT / "bin/homevpn-import", "-state-dir", STATE, "-xray", ROOT / "xray",
                 "-url-file", "-", input=TARGET + "/subscription\n", stdout=subprocess.PIPE)
    assert json.loads(result.stdout)["report"]["accepted"] == 1
    run("systemctl", "enable", "--now", *UNITS)
    wait_for(confirm, "the running watcher confirms initial parameters")
    assert b"HomeVPN Monitor" in request("/")
    wait_for(lambda: successes() >= 1, "first HTTPS success via Xray", 40)
    snapshot = json.loads(request("/api/snapshot"))
    assert snapshot["summary"]["active"] == snapshot["summary"]["success"] == 1
    assert DB.stat().st_mode & 0o777 == 0o600
    check_changed_resolution()
    for unit in UNITS:
        pid = unit_pid(unit)
        assert output("ps", "-o", "user=", "-p", str(pid)) == "homevpn"
        assert TARGET.encode() not in (Path("/proc") / str(pid) / "cmdline").read_bytes()

    view = settings()
    request("/api/settings/monitoring", {"revision": "", "interval_minutes": 1,
            "parallelism": 2, "timeout_seconds": 10, "control_url": "", "vpn_url": ""}, view["csrf_token"])
    wait_for(lambda: confirm(2), "saved settings applied")
    saved = (STATE / "monitor-settings.json").read_bytes()
    duplicate = subprocess.run(
        ["runuser", "-u", "homevpn", "--", CURRENT / "bin/homevpn-watch", "-state-dir", STATE,
         "-xray", ROOT / "xray", "-once"], capture_output=True, timeout=10,
    )
    assert duplicate.returncode and json.loads(duplicate.stdout)["error_category"] == "watcher_already_running"
    original_pid = [unit_pid(unit) for unit in UNITS]
    run("systemctl", "stop", *UNITS)
    assert all(unit_pid(unit) == 0 for unit in UNITS)
    run("systemctl", "start", *UNITS)
    assert all(unit_pid(unit) and unit_pid(unit) != old for unit, old in zip(UNITS, original_pid))
    wait_for(lambda: confirm(2), "stop/start")
    run("systemctl", "restart", *UNITS)
    wait_for(lambda: confirm(2), "manual restart")
    for unit in UNITS:
        previous = unit_pid(unit)
        run("systemctl", "kill", "--signal=SIGKILL", "--kill-whom=main", unit)
        wait_for(lambda: unit_pid(unit) not in (0, previous), f"automatic restart of {unit}")
    wait_for(lambda: confirm(2), "after crash")
    assert '"status":"complete"' in output("journalctl", "--no-pager", "-u", UNITS[0], "-o", "cat")

    live_inode = DB.stat().st_ino
    rows = observations()
    run(first / "homevpn-admin", "install")
    assert ENV.read_text() == config and (STATE / "monitor-settings.json").read_bytes() == saved
    assert set(rows) <= set(observations()) and DB.stat().st_ino == live_inode

    ENV.chmod(0o644)  # Exercise the mode shipped by the previous release.
    run(update / "homevpn-admin", "update")
    assert ENV.stat().st_mode & 0o777 == 0o600
    wait_for(lambda: confirm(2), "after update")
    assert CURRENT.resolve().name == release_id(update)
    assert ENV.read_text() == config and (STATE / "monitor-settings.json").read_bytes() == saved
    assert set(rows) <= set(observations()) and DB.stat().st_ino == live_inode

    backup = Path(output(CURRENT / "homevpn-admin", "backup").split("Backup: ")[-1])
    assert backup.stat().st_mode & 0o777 == 0o700
    assert (backup / DB.name).stat().st_mode & 0o777 == 0o600
    backed_up = observations(backup / DB.name)
    assert set(rows) <= set(backed_up)
    run(CURRENT / "homevpn-admin", "rollback", release_id(first))
    wait_for(lambda: confirm(2), "after version rollback")
    assert set(rows) <= set(observations()) and CURRENT.resolve().name == release_id(first)
    view = settings()
    request("/api/settings/monitoring", {"revision": view["monitoring"]["saved"]["revision"],
            "interval_minutes": 1, "parallelism": 3, "timeout_seconds": 10, "control_url": "", "vpn_url": ""}, view["csrf_token"])
    wait_for(lambda: confirm(3), "changed setting before restore")
    assert (STATE / "monitor-settings.json").read_bytes() != saved
    run("systemctl", "stop", *UNITS)
    ENV.write_text(config.replace("HOMEVPN_TIMEOUT=10s", "HOMEVPN_TIMEOUT=11s"))
    run(CURRENT / "homevpn-admin", "restore", backup)
    assert observations() == backed_up and DB.stat().st_ino != live_inode
    assert ENV.stat().st_mode & 0o777 == 0o600
    assert ENV.read_text() == config and (STATE / "monitor-settings.json").read_bytes() == saved

    # PID 1 must refuse startup while a restore checkpoint needs recovery.
    pending = Path("/var/backups/homevpn-monitor/.restore-pending")
    pending.mkdir(mode=0o700)
    run("systemctl", "start", *UNITS)
    assert all(unit_pid(unit) == 0 for unit in UNITS)
    pending.rmdir()
    # Leave enabled services stopped. The harness stops and cold-starts PID 1.
    run("systemctl", "is-enabled", *UNITS)
    (ROOT / "before-boot").write_text(str(successes()))
    print("install, Xray, settings, stop/start/restart, crash, update, backup, rollback and restore passed")


def verify_boot_and_uninstall():
    before = int((ROOT / "before-boot").read_text())
    wait_for(lambda: confirm(2), "services autostart on boot", 60)
    wait_for(lambda: successes() > before, "new observation after boot", 75)
    for unit in UNITS:
        run("systemctl", "is-enabled", unit)
    run("systemctl", "stop", *UNITS)
    rows = observations()
    run(CURRENT / "homevpn-admin", "uninstall")
    assert not CURRENT.exists() and observations() == rows
    assert ENV.exists() and (STATE / "monitor-settings.json").exists()
    print("systemd cold boot and uninstall retaining data passed")


if __name__ == "__main__":
    {"exercise": install_and_exercise, "after-boot": verify_boot_and_uninstall}[sys.argv[1]]()
