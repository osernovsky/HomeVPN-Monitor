"""Assertions for a disposable systemd container with preloaded release archives."""
import contextlib
import json
import os
import pwd
import runpy
import shutil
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
# PrivateTmp создаёт доступный для записи /tmp до включения ProtectSystem=strict.
HARDENING = (
    ("PrivateTmp", "no", "yes"),
    ("ProtectSystem", "no", "strict"),
    ("ProtectHome", "no", "yes"),
    ("ProtectKernelTunables", "no", "yes"),
    ("ProtectControlGroups", "no", "yes"),
    ("RestrictAddressFamilies", "", "AF_UNIX AF_INET AF_INET6 AF_NETLINK"),
)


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


def security_report(heading):
    lines = output("systemd-analyze", "security", "--no-pager", *UNITS).splitlines()
    scores = [line.strip() for line in lines if "Overall exposure level" in line]
    assert len(scores) == len(UNITS)
    print(heading, *scores, sep="\n", flush=True)


def exercise_hardening():
    # Каждый шаг запускает оба настоящих сервиса и ждёт новые данные SQLite.
    paths = [Path("/etc/systemd/system") / (unit + ".d") / "isolation.conf" for unit in UNITS]
    for count in range(len(HARDENING) + 1):
        variant = ["[Service]"]
        for index, (name, disabled, enabled) in enumerate(HARDENING):
            if name == "RestrictAddressFamilies":
                variant.append(f"{name}=")
            if value := enabled if index < count else disabled:
                variant.append(f"{name}={value}")
        for path in paths:
            path.write_text("\n".join(variant) + "\n")
            path.chmod(0o644)
        run("systemctl", "daemon-reload")
        before = successes()
        run("systemctl", "restart", *UNITS)
        wait_for(confirm, "подтверждение настроек после включения изоляции")
        wait_for(lambda: successes() > before, "новое измерение при поэтапном включении изоляции", 40)
        assert json.loads(request("/api/snapshot"))["summary"]["active"] == 1
        if count:
            print("Проверено в systemd:", HARDENING[count - 1][0], flush=True)
        else:
            security_report("Оценка systemd до дополнительных ограничений")
    for path in paths:
        path.unlink()
    run("systemctl", "daemon-reload")
    run("systemd-analyze", "verify", *UNITS)
    security_report("Оценка systemd после включения ограничений")

    # Статический oneshot запускается через PID 1 даже в госте без системной D-Bus шины.
    unit = "homevpn-fixture-probes.service"
    profile = Path("/etc/systemd/system") / unit
    profile.write_text("\n".join([
        "[Unit]", "Description=Синтетические проверки транспортов Xray",
        "[Service]", "Type=oneshot", "User=homevpn", "Group=homevpn", "NoNewPrivileges=yes",
        # TestXrayProbe исполняет временную обёртку. Docker монтирует обычный /tmp с noexec.
        "StateDirectory=homevpn-fixture-probes", "StateDirectoryMode=0700",
        "Environment=HOMEVPN_TEST_XRAY=/fixture/xray TMPDIR=/var/lib/homevpn-fixture-probes",
        *(f"{name}={enabled}" for name, _, enabled in HARDENING),
        f"ExecStart={ROOT / 'probe-integration.test'} -test.v -test.run=TestXray(Probe|PinnedTransports)",
    ]) + "\n")
    profile.chmod(0o644)
    run("systemctl", "daemon-reload")
    try:
        run("systemctl", "start", unit)
    finally:
        run("journalctl", "--no-pager", "-u", unit, "-o", "cat")


@contextlib.contextmanager
def separate_watcher():
    state = STATE.with_name("homevpn-isolated-fixture")
    state.mkdir(mode=0o700)
    user = pwd.getpwnam("homevpn")
    os.chown(state, user.pw_uid, user.pw_gid)
    shutil.copyfile(STATE / "monitor-settings.json", state / "monitor-settings.json")
    config = state / "monitor-settings.json"
    os.chown(config, user.pw_uid, user.pw_gid)
    config.chmod(0o600)
    independent_db = state / DB.name
    with contextlib.closing(sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True)) as source, \
            contextlib.closing(sqlite3.connect(independent_db)) as target:
        source.backup(target)
    os.chown(independent_db, user.pw_uid, user.pw_gid)
    independent_db.chmod(0o600)
    env = {**os.environ, "SSL_CERT_FILE": str(ROOT / "cert.pem")}
    watcher = subprocess.Popen([CURRENT / "bin/homevpn-watch", "-state-dir", state,
                                "-xray", ROOT / "xray"], env=env, stdout=subprocess.PIPE, text=True,
                               user=user.pw_uid, group=user.pw_gid, extra_groups=[])

    def listening():
        if watcher.poll() is not None:
            raise RuntimeError("Независимый синтетический планировщик завершился: " + watcher.stdout.read())
        return (state / "watch.sock").is_socket()

    try:
        wait_for(listening, "независимый тестовый планировщик")
        yield watcher
        assert watcher.poll() is None and (state / "watch.sock").is_socket()
    finally:
        watcher.terminate()
        watcher.communicate(timeout=15)


def unit_pid(unit):
    return int(output("systemctl", "show", unit, "--property=MainPID", "--value"))


def confirm(expected=1):
    monitor = settings()["monitoring"]
    return monitor["state"] == "applied" and monitor["applied"]["parallelism"] == expected


def release_id(directory):
    version, commit, _ = (directory / "BUILD").read_text().splitlines()
    return f"{version}-{commit}"


def exercise_late_failure(first, update):
    admin = runpy.run_path(str(first / "homevpn-admin"))["change_release"].__globals__
    original = admin["start_and_check"]
    before = set(observations())
    new_rows = set()
    backups = Path("/var/backups/homevpn-monitor")
    older_backups = set(backups.iterdir())

    def fail_after_readiness(active, release):
        original(active, release)
        new_rows.update(set(observations()) - before)
        assert new_rows
        raise ValueError("синтетический поздний сбой после записи")

    admin["start_and_check"] = fail_after_readiness
    try:
        try:
            admin["change_release"](CURRENT.resolve(), admin["stage_release"](update))
        except ValueError as error:
            assert "синтетический поздний сбой" in str(error), error
        else:
            raise AssertionError("ожидался поздний сбой")
    finally:
        admin["start_and_check"] = original
    assert CURRENT.resolve().name == release_id(first)
    assert before | new_rows <= set(observations())
    preserved = [path for path in set(backups.iterdir()) - older_backups
                 if (path / DB.name).is_file() and (path / "release").is_file()
                 and (path / "release").read_text().strip() == release_id(update)]
    assert any(new_rows <= set(observations(path / DB.name)) for path in preserved)
    wait_for(lambda: confirm(2), "подтверждение после автоматического возврата бинарников")


def exercise_late_restore(first, backup):
    admin = runpy.run_path(str(first / "homevpn-admin"))["restore"].__globals__
    original = admin["start_and_check"]
    before = set(observations(backup / DB.name))
    measured = set()
    backups = Path("/var/backups/homevpn-monitor")
    older_backups = set(backups.iterdir())

    def fail_after_readiness(active, release):
        original(active, release)
        measured.update(set(observations()) - before)
        assert measured
        raise ValueError("синтетический поздний сбой после восстановления")

    admin["start_and_check"] = fail_after_readiness
    try:
        try:
            admin["restore"](backup, CURRENT.resolve())
        except ValueError as error:
            assert "синтетический поздний сбой" in str(error), error
        else:
            raise AssertionError("ожидался поздний сбой восстановления")
    finally:
        admin["start_and_check"] = original
    assert all(unit_pid(unit) == 0 for unit in UNITS)
    assert before | measured <= set(observations())
    preserved = [path for path in set(backups.iterdir()) - older_backups
                 if (path / "release").is_file() and (path / DB.name).is_file()]
    assert any(measured <= set(observations(path / DB.name)) for path in preserved)
    run("systemctl", "start", *UNITS)


def exercise_published_rollback(first):
    published = ROOT / "published"
    identifier = release_id(published)
    assert identifier == "v0.4.0-449fb2455a0b35f129d3a46504956b2e7e5e2234"
    api = runpy.run_path(str(first / "homevpn-admin"))
    api["stage_release"](published)
    run("systemctl", "start", UNITS[1])
    wait_for(lambda: bool(request("/api/snapshot")), "веб-панель без планировщика")
    assert unit_pid(UNITS[0]) == 0
    now = time.time_ns()
    with contextlib.closing(sqlite3.connect(DB)) as db, db:
        series_id = db.execute("SELECT id FROM check_series ORDER BY id LIMIT 1").fetchone()[0]
        for offset, category in enumerate(("address_blocked", "address_unresolved")):
            db.execute("INSERT INTO measurements (series_id, checked_at_ns, outcome, error_category)"
                       " VALUES (?, ?, 'infrastructure', ?)", (series_id, now + offset, category))
        db.execute("""UPDATE check_series SET total=total+2, last_at_ns=?, last_outcome='infrastructure',
                   last_latency_ns=NULL, last_error_category='address_unresolved' WHERE id=?""", (now + 1, series_id))
        db.execute("UPDATE subscription_imports SET category='address_blocked'")
    before = observations()
    counters = valid_stats()
    initial_import = settings()["subscription"]["last_operation"]
    assert initial_import["error_category"] == "address_blocked"
    bad = subprocess.run(("runuser", "-u", "homevpn", "--", published / "bin/homevpn-status",
                          "-state-dir", STATE, "-vpn-url", TARGET + "/probe"),
                         text=True, capture_output=True, timeout=10)
    assert bad.returncode and json.loads(bad.stdout)["error_category"] == "unsupported_storage_schema"
    pid_before = unit_pid(UNITS[1])
    blocked = subprocess.run((CURRENT / "homevpn-admin", "rollback", identifier),
                             text=True, capture_output=True, timeout=25)
    assert blocked.returncode and "--normalize-address-events" in blocked.stderr
    assert unit_pid(UNITS[1]) == pid_before and CURRENT.resolve().name == release_id(first)
    assert observations() == before

    result = output(CURRENT / "homevpn-admin", "rollback", identifier, "--normalize-address-events")
    path = next(Path(line.removeprefix("Backup: ")) for line in result.splitlines() if line.startswith("Backup: "))
    assert observations(path / DB.name) == before
    assert CURRENT.resolve().name == identifier and unit_pid(UNITS[0]) == 0
    assert observations() == [
        (*row[:5], "setup" if row[5] in {"address_blocked", "address_unresolved"} else row[5])
        for row in before
    ]
    assert valid_stats() == counters
    assert json.loads(request("/api/snapshot"))["summary"]["active"] == 1
    old_import = settings()["subscription"]["last_operation"]
    assert old_import["error_category"] == "network" and old_import["counts"] == initial_import["counts"]
    run(first / "homevpn-admin", "update")
    assert CURRENT.resolve().name == release_id(first) and unit_pid(UNITS[0]) == 0
    run("systemctl", "stop", UNITS[1])
    print("Откат на опубликованную v0.4.0 с сохранением всех измерений и счётчиков подтверждён.", flush=True)


def prepare_https_fixture(listen="127.0.0.1:8080"):
    config = ENV.read_text()
    for before, after in {
        f"HOMEVPN_LISTEN={listen}": "HOMEVPN_LISTEN=127.0.0.1:18080",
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
            # Испытание запускает сервисы подряд быстрее штатного ограничения системы.
            "[Unit]\nStartLimitBurst=40\nWants=homevpn-fixture.service\nAfter=homevpn-fixture.service\n"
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
    return config


def install_and_exercise():
    first = ROOT / "initial"
    update = ROOT / "update"
    assert release_id(first).split("-", 1)[0] == release_id(update).split("-", 1)[0]
    assert release_id(first) != release_id(update)
    assert not Path("/usr/bin/go").exists() and not Path("/usr/bin/node").exists()
    assert output("ps", "-p", "1", "-o", "comm=") == "systemd"
    run(first / "homevpn-admin", "install")
    run("systemd-analyze", "verify", *UNITS)
    assert not DB.exists() and STATE.stat().st_mode & 0o777 == 0o700
    assert ENV.stat().st_mode & 0o777 == 0o600
    assert output(CURRENT / "bin/homevpn-watch", "--version") == (
        "HomeVPN Monitor " + release_id(first).replace("-", " (", 1) + ")"
    )

    config = prepare_https_fixture()
    run("systemctl", "start", UNITS[1])
    wait_for(settings, "панель до первого импорта")
    assert "ожидает первого импорта" in output(update / "homevpn-admin", "update")
    assert not DB.exists() and unit_pid(UNITS[0]) == 0
    run(CURRENT / "homevpn-admin", "rollback", release_id(first))
    assert not DB.exists() and unit_pid(UNITS[0]) == 0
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
    exercise_hardening()
    imported = json.loads(request("/api/settings/subscription", {}, settings()["csrf_token"]))
    assert imported["accepted"] == 1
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
    with separate_watcher():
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
    exercise_late_failure(first, update)
    exercise_late_restore(first, backup)
    run("systemctl", "stop", UNITS[1])
    unavailable = ROOT / "control-unavailable"
    unavailable.touch()
    try:
        log = output(update / "homevpn-admin", "update")
        assert "контрольная цель недоступна" in log
        assert CURRENT.resolve().name == release_id(update)
        assert unit_pid(UNITS[0]) and unit_pid(UNITS[1]) == 0
    finally:
        unavailable.unlink()
    run("systemctl", "start", UNITS[1])
    wait_for(lambda: confirm(2), "панель после отложенного цикла")
    run(CURRENT / "homevpn-admin", "rollback", release_id(first))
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
    exercise_published_rollback(first)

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
    os.umask(0o077)
    {"exercise": install_and_exercise, "after-boot": verify_boot_and_uninstall}[sys.argv[1]]()
