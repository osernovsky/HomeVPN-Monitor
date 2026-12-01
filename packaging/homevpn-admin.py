#!/usr/bin/env python3
"""Install and maintain HomeVPN Monitor on its target Ubuntu system."""
import argparse
import contextlib
import datetime
import fcntl
import os
import pwd
import re
import shutil
import sqlite3
import stat
import subprocess
import tempfile
import time
from pathlib import Path

APP = Path("/opt/homevpn-monitor")
CURRENT = APP / "current"
RELEASES = APP / "releases"
CONFIG = Path("/etc/homevpn-monitor")
STATE = Path("/var/lib/homevpn-monitor")
BACKUPS = Path("/var/backups/homevpn-monitor")
SYSTEMD = Path("/etc/systemd/system")
UNITS = ("homevpn-watch.service", "homevpn-web.service")
BINARIES = ("homevpn-watch", "homevpn-web", "homevpn-import", "homevpn-monitor", "homevpn-status")
DATABASE = "homevpn.sqlite3"
FILES = {"homevpn.env": CONFIG, "monitor-settings.json": STATE, "control.url": STATE, "vpn.url": STATE}
RELEASE_ID = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{40}")


def systemctl(*args, check=True):
    return subprocess.run(("systemctl", *args), check=check).returncode


def account():
    user = pwd.getpwnam("homevpn")
    if user.pw_uid == 0 or user.pw_gid == 0:
        raise ValueError("homevpn must be an unprivileged user and group")
    return user.pw_uid, user.pw_gid


def atomic_copy(src, dst, mode, owner=(0, 0)):
    fd, temporary = tempfile.mkstemp(dir=dst.parent, prefix=".homevpn-")
    try:
        with os.fdopen(fd, "wb") as target, src.open("rb") as source:
            shutil.copyfileobj(source, target)
            os.fchmod(target.fileno(), mode)
            os.fchown(target.fileno(), *owner)
            target.flush()
            os.fsync(target.fileno())
        os.replace(temporary, dst)
    finally:
        Path(temporary).unlink(missing_ok=True)


def initialize():
    try:
        pwd.getpwnam("homevpn")
    except KeyError:
        subprocess.run(["useradd", "--system", "--user-group", "--home-dir", str(STATE),
                        "--shell", "/usr/sbin/nologin", "homevpn"], check=True)
    identity = account()
    for path, mode, owner in ((APP, 0o755, (0, 0)), (RELEASES, 0o755, (0, 0)),
                              (CONFIG, 0o755, (0, 0)), (STATE, 0o700, identity), (BACKUPS, 0o700, (0, 0))):
        try:
            path.mkdir(mode=mode)
        except FileExistsError:
            info = path.lstat()
            if not stat.S_ISDIR(info.st_mode) or (info.st_uid, info.st_gid) != owner or info.st_mode & 0o022:
                raise ValueError(f"unexpected owner or permissions: {path}")
            if mode == 0o700 and stat.S_IMODE(info.st_mode) != mode:
                raise ValueError(f"expected mode 0700: {path}")
        else:
            path.chmod(mode)
            os.chown(path, *owner)


def stage_release(source):
    version, commit, architecture = (source / "BUILD").read_text().splitlines()
    identifier = f"{version}-{commit}"
    host_arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine)
    if not RELEASE_ID.fullmatch(identifier) or not host_arch or architecture != host_arch:
        raise ValueError("invalid release metadata or wrong host architecture")
    destination = RELEASES / identifier
    payload = ("BUILD", "homevpn-admin", "homevpn.env", "INSTALL.md", "RELEASE.md",
               "LICENSE", "DEPENDENCIES", "bin", "licenses", "systemd")
    if destination.exists():
        # A release ID always selects the first installed copy.
        if (destination / "BUILD").read_bytes() != (source / "BUILD").read_bytes():
            raise ValueError("installed release identity differs")
        return destination
    with tempfile.TemporaryDirectory(dir=RELEASES) as temporary:
        staged = Path(temporary) / identifier
        staged.mkdir()
        staged.chmod(0o755)
        for name in payload:
            incoming = source / name
            if incoming.is_dir():
                shutil.copytree(incoming, staged / name)
            else:
                shutil.copy2(incoming, staged / name)
        for name in BINARIES:
            if not os.access(staged / "bin" / name, os.X_OK):
                raise ValueError(f"missing executable: {name}")
        for unit in UNITS:
            if not (staged / "systemd" / unit).is_file():
                raise ValueError(f"missing unit: {unit}")
        staged.rename(destination)
    return destination


def activate(release):
    # The services are stopped before changes to units or the common pointer.
    for unit in UNITS:
        atomic_copy(release / "systemd" / unit, SYSTEMD / unit, 0o644)
    with tempfile.TemporaryDirectory(dir=APP) as temporary:
        link = Path(temporary) / "current"
        link.symlink_to(release)
        os.replace(link, CURRENT)
    systemctl("daemon-reload")


def initial_install(source):
    initialize()
    release = stage_release(source)
    if CURRENT.is_symlink():
        if CURRENT.resolve(strict=True) != release:
            raise ValueError("another release is active; use update")
        systemctl("daemon-reload")
        print(release.name)
        return
    if not (CONFIG / "homevpn.env").exists():
        atomic_copy(release / "homevpn.env", CONFIG / "homevpn.env", 0o644)
    activate(release)
    print(release.name)


def db_connection(path, readonly=False):
    uri = path.as_uri() + ("?mode=ro" if readonly else "?mode=rwc")
    return contextlib.closing(sqlite3.connect(uri, uri=True, timeout=5))


def verify_database(connection):
    if (connection.execute("PRAGMA application_id").fetchone()[0] != 0x4856504D
            or connection.execute("PRAGMA user_version").fetchone()[0] != 2):
        raise ValueError("database must be a HomeVPN Monitor schema 2 database")
    if (connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
            or connection.execute("PRAGMA foreign_key_check").fetchone() is not None):
        raise ValueError("SQLite integrity or foreign key check failed")


def verify_files(directory):
    for name in (DATABASE, *FILES):
        path = directory / name
        if path.is_symlink() or (path.exists() and not path.is_file()):
            raise ValueError(f"expected regular file: {name}")


def copy_database(src, dst):
    with db_connection(src, readonly=True) as source, db_connection(dst) as target:
        source.backup(target)
        verify_database(target)


def backup_state():
    verify_files(STATE)
    verify_files(CONFIG)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    with tempfile.TemporaryDirectory(dir=BACKUPS, prefix=".pending-") as work:
        snapshot = Path(work) / "snapshot"
        snapshot.mkdir(mode=0o700)
        copy_database(STATE / DATABASE, snapshot / DATABASE)
        for filename, directory in FILES.items():
            source = directory / filename
            if source.exists():
                atomic_copy(source, snapshot / filename, 0o600)
        (snapshot / "release").write_text(CURRENT.resolve(strict=True).name + "\n")
        destination = BACKUPS / f"{stamp}-{Path(work).name.removeprefix('.pending-')}"
        snapshot.rename(destination)
    print(f"Backup: {destination}", flush=True)
    return destination


def stop_services():
    systemctl("stop", *reversed(UNITS))


def active_services():
    return [unit for unit in UNITS if systemctl("is-active", "--quiet", unit, check=False) == 0]


def start_services(active):
    if active:
        systemctl("start", *active)
        # Type=exec confirms the executable was spawned. Check that the services
        # stay up through immediate application validation and startup errors.
        time.sleep(2)
        for unit in active:
            systemctl("is-active", "--quiet", unit)


def with_stopped_services(action):
    active = active_services()
    try:
        stop_services()
        return action()
    finally:
        start_services(active)


def change_release(previous, release):
    if previous == release:
        print(release.name)
        return
    active = active_services()
    switched = False
    try:
        stop_services()
        backup_state()
        switched = True
        activate(release)
        start_services(active)
    except Exception:
        if switched:
            stop_services()
            activate(previous)
        start_services(active)
        raise
    print(release.name)


def apply_restore(directory):
    copy_database(directory / DATABASE, STATE / DATABASE)
    state_owner = account()
    for suffix in ("", "-wal", "-shm", "-journal"):
        path = STATE / (DATABASE + suffix)
        if path.exists():
            os.chown(path, *state_owner)
            path.chmod(0o600)
    for name, location in FILES.items():
        src, dst = directory / name, location / name
        if src.exists():
            atomic_copy(src, dst, 0o644 if location == CONFIG else 0o600,
                        (0, 0) if location == CONFIG else state_owner)
        else:
            dst.unlink(missing_ok=True)


def restore(directory):
    verify_files(directory)
    with db_connection(directory / DATABASE, readonly=True) as source:
        verify_database(source)
    if not (directory / "homevpn.env").is_file():
        raise ValueError("backup is missing homevpn.env")
    verify_files(STATE)
    verify_files(CONFIG)
    active = active_services()
    previous = None
    dirty = False
    try:
        stop_services()
        if (STATE / DATABASE).exists():
            previous = backup_state()
        dirty = True
        apply_restore(directory)
        start_services(active)
    except Exception:
        if dirty and previous:
            stop_services()
            apply_restore(previous)
        if not dirty or previous:
            start_services(active)
        raise


def admin():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("install", "update", "backup", "uninstall"):
        commands.add_parser(name)
    commands.add_parser("rollback").add_argument("release")
    commands.add_parser("restore").add_argument("directory", type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0 or not Path("/run/systemd/system").is_dir():
        parser.exit(1, "Run this command as root on the target system with systemd.\n")
    os.umask(0o077)
    with Path("/run/lock/homevpn-admin.lock").open("a") as lease:
        fcntl.flock(lease, fcntl.LOCK_EX)
        source = Path(__file__).resolve().parent
        try:
            if args.action == "install":
                initial_install(source)
                return
            previous = CURRENT.resolve(strict=True)
            if args.action == "update":
                change_release(previous, stage_release(source))
            elif args.action == "rollback":
                if not RELEASE_ID.fullmatch(args.release) or not (RELEASES / args.release / "BUILD").is_file():
                    raise ValueError("unknown installed release")
                change_release(previous, RELEASES / args.release)
            elif args.action == "backup":
                with_stopped_services(backup_state)
            elif args.action == "restore":
                restore(args.directory.resolve(strict=True))
            elif args.action == "uninstall":
                systemctl("disable", "--now", *UNITS)
                for unit in UNITS:
                    (SYSTEMD / unit).unlink(missing_ok=True)
                systemctl("daemon-reload")
                shutil.rmtree(APP)
        except (OSError, ValueError, sqlite3.Error, subprocess.CalledProcessError) as error:
            parser.exit(1, f"Maintenance failed ({type(error).__name__}): {error}\n")


if __name__ == "__main__":
    admin()
