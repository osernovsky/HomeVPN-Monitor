#!/usr/bin/env python3
"""Install and maintain HomeVPN Monitor on its target Ubuntu system."""
import argparse
import contextlib
import datetime
import errno
import fcntl
import http.client
import json
import math
import os
import pwd
import re
import shutil
import signal
import socket
import sqlite3
import stat
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

APP = Path("/opt/homevpn-monitor")
CURRENT = APP / "current"
RELEASES = APP / "releases"
CONFIG = Path("/etc/homevpn-monitor")
STATE = Path("/var/lib/homevpn-monitor")
BACKUPS = Path("/var/backups/homevpn-monitor")
SYSTEMD = Path("/etc/systemd/system")
LOCKDIR = Path("/run/lock")
PENDING = ".restore-pending"
UNITS = ("homevpn-watch.service", "homevpn-web.service")
BINARIES = ("homevpn-watch", "homevpn-web", "homevpn-import", "homevpn-monitor", "homevpn-status")
DATABASE = "homevpn.sqlite3"
ENV = "homevpn.env"
STATE_FILES = (DATABASE, "monitor-settings.json", "control.url", "vpn.url")
SIDECARS = tuple(DATABASE + suffix for suffix in ("-journal", "-wal", "-shm"))
PAYLOAD = ("BUILD", "homevpn-admin", ENV, "INSTALL.md", "RELEASE.md",
           "LICENSE", "DEPENDENCIES", "bin", "licenses", "systemd")
RELEASE_ID = re.compile(r"v[0-9]+\.[0-9]+\.[0-9]+-[0-9a-f]{40}")
DIR_FLAGS = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
ROOT = (0, 0)
STICKY_DIRS = {Path("/tmp"), Path("/var/tmp"), LOCKDIR}


def systemctl(*args, check=True):
    return subprocess.run(("systemctl", *args), check=check).returncode


def account():
    user = pwd.getpwnam("homevpn")
    if user.pw_uid == 0 or user.pw_gid == 0:
        raise ValueError("homevpn must be an unprivileged user and group")
    return user.pw_uid, user.pw_gid


def identity(info):
    return (info.st_uid, info.st_gid)


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, identity(info), info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def inspect(directory, name):
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None


def check_directory(info, path, owner, mode, trusted_uids):
    perm = stat.S_IMODE(info.st_mode)
    sticky = path in STICKY_DIRS and identity(info) == ROOT and perm & stat.S_ISVTX
    if ((identity(info) != owner if owner is not None else info.st_uid not in trusted_uids)
            or (mode is not None and perm != mode) or (perm & 0o022 and not sticky)):
        raise ValueError(f"unsafe directory owner or permissions: {path.name or '/'}")


@contextlib.contextmanager
def directory(path, owner=ROOT, mode=None, *, trusted_uids=(0,)):
    """Pin each component, rejecting links and writable parents."""
    path = path.absolute()
    if ".." in path.parts:
        raise ValueError("parent traversal in directory path")
    fd = os.open("/", DIR_FLAGS)
    current = Path("/")
    try:
        check_directory(os.fstat(fd), current, ROOT, None, trusted_uids)
        for part in path.parts[1:]:
            child = os.open(part, DIR_FLAGS, dir_fd=fd)
            os.close(fd)
            fd = child
            current /= part
            last = current == path
            check_directory(os.fstat(fd), current, owner if last else (ROOT if trusted_uids == (0,) else None),
                            mode if last else None, trusted_uids)
        yield fd
    finally:
        os.close(fd)


def check_file(info, name, owner, modes):
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or (identity(info) != owner if isinstance(owner, tuple) else info.st_uid not in owner)
            or stat.S_IMODE(info.st_mode) not in modes):
        raise ValueError(f"unsafe file type, links, owner or permissions: {name}")


@contextlib.contextmanager
def file_in(directory_fd, name, owner=ROOT, modes=(0o600,), *, optional=False):
    first = inspect(directory_fd, name)
    if first is None and optional:
        yield None
        return
    if first is None:
        raise ValueError(f"missing required file: {name}")
    check_file(first, name, owner, modes)
    # O_PATH pins the object without opening a device or FIFO for I/O.
    pinned = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=directory_fd)
    try:
        actual = os.fstat(pinned)
        check_file(actual, name, owner, modes)
        if fingerprint(first) != fingerprint(actual):
            raise ValueError(f"file changed while opening: {name}")
        # This is the kernel's link to the validated descriptor.
        fd = os.open(f"/proc/self/fd/{pinned}", os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            yield source
    finally:
        os.close(pinned)


def write_file(directory_fd, name, source, mode=0o600, owner=ROOT):
    fd = os.open(name, os.O_WRONLY | os.O_NOFOLLOW | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=directory_fd)
    with os.fdopen(fd, "wb") as target:
        shutil.copyfileobj(source, target)
        os.fchown(target.fileno(), *owner)
        os.fchmod(target.fileno(), mode)
        target.flush()
        os.fsync(target.fileno())


def fsync_path(path):
    with directory(path) as fd:
        os.fsync(fd)


def atomic_copy(src, dst, mode, owner=ROOT):
    # Both parents here are root-managed directories.
    with directory(src.parent) as source_fd, directory(dst.parent) as destination_fd:
        with tempfile.TemporaryDirectory(dir=dst.parent, prefix=".homevpn-") as work:
            with directory(Path(work)) as staged, file_in(source_fd, src.name, modes=(0o600, 0o644)) as source:
                write_file(staged, dst.name, source, mode, owner)
                os.replace(dst.name, dst.name, src_dir_fd=staged, dst_dir_fd=destination_fd)
                os.fsync(destination_fd)


def ensure_directory(path, mode, owner):
    with directory(path.parent) as parent:
        try:
            os.mkdir(path.name, mode=0o700, dir_fd=parent)
        except FileExistsError:
            pass
        else:
            fd = os.open(path.name, DIR_FLAGS, dir_fd=parent)
            try:
                os.fchown(fd, *owner)
                os.fchmod(fd, mode)
                os.fsync(fd)
                os.fsync(parent)
            finally:
                os.close(fd)
    with directory(path, owner, 0o700 if mode == 0o700 else None):
        pass


def initialize():
    try:
        pwd.getpwnam("homevpn")
    except KeyError:
        subprocess.run(["useradd", "--system", "--user-group", "--home-dir", str(STATE),
                        "--shell", "/usr/sbin/nologin", "homevpn"], check=True)
    for path, mode, owner in ((APP, 0o755, ROOT), (RELEASES, 0o755, ROOT), (CONFIG, 0o755, ROOT),
                              (STATE, 0o700, account()), (BACKUPS, 0o700, ROOT)):
        ensure_directory(path, mode, owner)


def copy_payload(source, destination, names, trusted):
    for name in names:
        info = inspect(source, name)
        if info is None:
            raise ValueError(f"missing release member: {name}")
        if stat.S_ISDIR(info.st_mode):
            child = os.open(name, DIR_FLAGS, dir_fd=source)
            try:
                actual = os.fstat(child)
                check_directory(actual, Path(name), None, None, trusted)
                if fingerprint(info) != fingerprint(actual):
                    raise ValueError("release directory changed while opening")
                os.mkdir(name, 0o700, dir_fd=destination)
                target = os.open(name, DIR_FLAGS, dir_fd=destination)
                try:
                    os.fchmod(target, 0o755)
                    copy_payload(child, target, os.listdir(child), trusted)
                    os.fsync(target)
                finally:
                    os.close(target)
            finally:
                os.close(child)
        else:
            with file_in(source, name, trusted, (0o600, 0o644, 0o700, 0o755)) as member:
                before = os.fstat(member.fileno())
                write_file(destination, name, member, 0o755 if before.st_mode & 0o100 else 0o644)
                if fingerprint(before) != fingerprint(os.fstat(member.fileno())):
                    raise ValueError("release file changed while copying")


def release_id(data):
    version, commit, architecture = data.decode("ascii").splitlines()
    identifier = f"{version}-{commit}"
    host_arch = {"x86_64": "amd64", "aarch64": "arm64"}.get(os.uname().machine)
    if not RELEASE_ID.fullmatch(identifier) or not host_arch or architecture != host_arch:
        raise ValueError("invalid release metadata or wrong host architecture")
    return identifier


def installed_build(release):
    if release.parent != RELEASES or not RELEASE_ID.fullmatch(release.name):
        raise ValueError("invalid installed release path")
    with directory(release) as fd, file_in(fd, "BUILD", modes=(0o600, 0o644)) as build:
        data = build.read(1025)
    if release_id(data) != release.name:
        raise ValueError("installed release identity differs")
    return data


def current_release(*, optional=False):
    with directory(APP) as fd:
        info = inspect(fd, CURRENT.name)
        if optional and info is None:
            return None
        if info is None or not stat.S_ISLNK(info.st_mode) or identity(info) != ROOT:
            raise ValueError("invalid current release link")
        release = Path(os.readlink(CURRENT.name, dir_fd=fd))
    installed_build(release)
    return release


def stage_release(source):
    owner = int(os.environ.get("SUDO_UID", "0"))
    trusted = (0, owner) if owner else (0,)
    with directory(source, owner=None, trusted_uids=trusted) as source_fd:
        with file_in(source_fd, "BUILD", frozenset(trusted), (0o600, 0o644)) as build:
            data = build.read(1025)
        destination = RELEASES / release_id(data)
        with directory(RELEASES) as releases_fd:
            if inspect(releases_fd, destination.name) is not None:
                if installed_build(destination) != data:
                    raise ValueError("installed release identity differs")
                return destination
            with tempfile.TemporaryDirectory(dir=RELEASES) as temporary:
                staged = Path(temporary)
                with directory(staged) as fd:
                    copy_payload(source_fd, fd, PAYLOAD, frozenset(trusted))
                    os.fchmod(fd, 0o755)
                    os.fsync(fd)
                with directory(staged) as fd, file_in(fd, "BUILD", modes=(0o644,)) as copied:
                    if copied.read(1025) != data:
                        raise ValueError("release metadata changed while staging")
                with directory(staged / "bin") as fd:
                    for name in BINARIES:
                        with file_in(fd, name, modes=(0o755,)):
                            pass
                with directory(staged / "systemd") as fd:
                    for unit in UNITS:
                        with file_in(fd, unit, modes=(0o644,)):
                            pass
                os.replace(staged.name, destination.name, src_dir_fd=releases_fd, dst_dir_fd=releases_fd)
                os.fsync(releases_fd)
    return destination


def activate(release):
    # The services are stopped before changes to units or the common pointer.
    installed_build(release)
    for unit in UNITS:
        atomic_copy(release / "systemd" / unit, SYSTEMD / unit, 0o644)
    with directory(APP) as app, tempfile.TemporaryDirectory(dir=APP) as work, directory(Path(work)) as staged:
        os.symlink(release, CURRENT.name, dir_fd=staged)
        os.replace(CURRENT.name, CURRENT.name, src_dir_fd=staged, dst_dir_fd=app)
        os.fsync(app)
    systemctl("daemon-reload")


def restrict_env(*, optional=False):
    with directory(CONFIG) as fd, file_in(fd, ENV, modes=(0o600, 0o644), optional=optional) as config:
        if config is None:
            return False
        if stat.S_IMODE(os.fstat(config.fileno()).st_mode) != 0o600:
            os.fchmod(config.fileno(), 0o600)
            os.fsync(config.fileno())
    return True


def initial_install(source):
    initialize()
    release = stage_release(source)
    previous = current_release(optional=True)
    if previous is not None:
        if previous != release:
            raise ValueError("another release is active; use update")
        restrict_env()
        systemctl("daemon-reload")
    else:
        if not restrict_env(optional=True):
            atomic_copy(release / ENV, CONFIG / ENV, 0o600)
        activate(release)
    print(release.name)


def db_connection(path, mode):
    return contextlib.closing(sqlite3.connect(path.as_uri() + f"?mode={mode}", uri=True, timeout=5))


def verify_database(connection):
    connection.execute("PRAGMA trusted_schema=OFF")
    if (connection.execute("PRAGMA journal_mode").fetchone()[0] != "delete"
            or connection.execute("PRAGMA application_id").fetchone()[0] != 0x4856504D
            or connection.execute("PRAGMA user_version").fetchone()[0] != 2):
        raise ValueError("database must be a HomeVPN Monitor schema 2 database in DELETE journal mode")
    if (connection.execute("PRAGMA integrity_check").fetchall() != [("ok",)]
            or connection.execute("PRAGMA foreign_key_check").fetchone() is not None):
        raise ValueError("SQLite integrity or foreign key check failed")


def copy_database(src, dst):
    # SQLite sees only root-private staging paths, never a service-owned path.
    with db_connection(src, "ro") as source, db_connection(dst, "rwc") as target:
        verify_database(source)
        source.backup(target)
        verify_database(target)
    with directory(dst.parent) as fd, file_in(fd, dst.name) as database:
        os.fsync(database.fileno())


def reject_sidecars(fd):
    if any(inspect(fd, name) is not None for name in SIDECARS):
        raise ValueError("SQLite sidecar found; recover the database as its owner before maintenance")


def record_files(fd, names):
    return {name: fingerprint(info) if (info := inspect(fd, name)) is not None else None for name in names}


def copy_optional(source, destination, name, owner, modes=(0o600,), *, required=False):
    with file_in(source, name, owner, modes, optional=not required) as data:
        if data is not None:
            write_file(destination, name, data)
            return True
    return False


def stage_state(state_fd, config_fd, output, *, require_database):
    owner = account()
    before = record_files(state_fd, STATE_FILES + SIDECARS)
    reject_sidecars(state_fd)
    with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
        raw = Path(scratch)
        with directory(raw) as staging, directory(output) as target:
            has_database = copy_optional(state_fd, staging, DATABASE, owner, required=require_database)
            for name in STATE_FILES[1:]:
                copy_optional(state_fd, target, name, owner)
            copy_optional(config_fd, target, ENV, ROOT, (0o600, 0o644), required=True)
        if has_database:
            copy_database(raw / DATABASE, output / DATABASE)
    if before != record_files(state_fd, STATE_FILES + SIDECARS):
        raise ValueError("working state changed during maintenance")
    fsync_path(output)


def stage_backup(source, output):
    with directory(source, ROOT, 0o700) as backup:
        reject_sidecars(backup)
        before = record_files(backup, STATE_FILES + (ENV,) + SIDECARS)
        with tempfile.TemporaryDirectory(dir=output.parent) as scratch:
            raw = Path(scratch)
            with directory(raw) as staging, directory(output) as target:
                copy_optional(backup, staging, DATABASE, ROOT, required=True)
                for name in STATE_FILES[1:]:
                    copy_optional(backup, target, name, ROOT)
                copy_optional(backup, target, ENV, ROOT, required=True)
            copy_database(raw / DATABASE, output / DATABASE)
        if before != record_files(backup, STATE_FILES + (ENV,) + SIDECARS):
            raise ValueError("backup changed while reading")
    fsync_path(output)


@contextlib.contextmanager
def state_access():
    owner = account()
    with directory(STATE, owner, 0o700) as state_fd, directory(CONFIG) as config_fd:
        # Cooperate with the watcher lease whenever it has already been created.
        with file_in(state_fd, "watch.lock", owner, optional=True) as watcher:
            if watcher is not None:
                fcntl.flock(watcher.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield state_fd, config_fd


def check_state_identity(state_fd):
    with directory(STATE, account(), 0o700) as named:
        pinned, current = os.fstat(state_fd), os.fstat(named)
        if (pinned.st_dev, pinned.st_ino) != (current.st_dev, current.st_ino):
            raise ValueError("state directory changed during maintenance")


def publish_backup(snapshot, release):
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    marker = snapshot / "release"
    marker.write_text(release.name + "\n")
    with directory(snapshot) as fd, file_in(fd, marker.name) as content:
        os.fsync(content.fileno())
        os.fsync(fd)
    destination = BACKUPS / f"{stamp}-{snapshot.parent.name.removeprefix('.pending-')}"
    snapshot.rename(destination)
    fsync_path(BACKUPS)
    print(f"Backup: {destination}", flush=True)
    return destination


LEGACY_ADDRESS_RELEASE = "v0.4.0-449fb2455a0b35f129d3a46504956b2e7e5e2234"
ADDRESS_COLUMNS = (
    ("measurements", "error_category", "setup"),
    ("check_series", "last_error_category", "setup"),
    ("subscription_imports", "category", "network"),
)
ADDRESS_EVENTS = ("address_blocked", "address_unresolved")


def legacy_address_count(connection):
    return sum(connection.execute(f"SELECT count(*) FROM {table} WHERE {column} IN (?, ?)",
                                  ADDRESS_EVENTS).fetchone()[0] for table, column, _ in ADDRESS_COLUMNS)


def require_compatible_rollback(release, normalize):
    if release.name != LEGACY_ADDRESS_RELEASE:
        if normalize:
            raise ValueError("преобразование категорий предназначено для опубликованной v0.4.0")
        return
    if normalize:
        return
    # Предварительный отказ возможен до остановки служб; снимок после остановки проверяется повторно.
    with directory(STATE, account(), 0o700) as state:
        missing = inspect(state, DATABASE) is None
    if missing:
        return
    query = " + ".join(f"(SELECT count(*) FROM {table} WHERE {column} IN (?, ?))"
                       for table, column, _ in ADDRESS_COLUMNS)
    child = """
import sqlite3, sys
from pathlib import Path
path, query, *categories = sys.argv[1:]
with sqlite3.connect(Path(path).as_uri() + '?mode=ro', uri=True, timeout=3) as db:
    db.execute('PRAGMA query_only=ON')
    print(db.execute('SELECT ' + query, categories).fetchone()[0])
"""
    if int(run_state_python(child, query, *(ADDRESS_EVENTS * len(ADDRESS_COLUMNS)))):
        raise ValueError("v0.4.0 не читает новые категории. Для подтверждённого отката укажите "
                         "--normalize-address-events")


def normalize_legacy_database(snapshot, state_fd, expected):
    # Преобразуем только проверенную копию. До подмены оригинал доступен в резервной копии.
    with tempfile.TemporaryDirectory(dir=BACKUPS, prefix=".normalize-") as work, \
            tempfile.TemporaryDirectory(dir=STATE.parent) as stage_dir, directory(Path(stage_dir)) as stage:
        converted = Path(work) / DATABASE
        copy_database(snapshot / DATABASE, converted)
        with db_connection(converted, "rw") as db:
            if db.execute("SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='trigger')").fetchone()[0]:
                raise ValueError("SQLite содержит неожиданные триггеры, преобразование остановлено")
            db.execute("BEGIN IMMEDIATE")
            for table, outcome, category in (("measurements", "outcome", "error_category"),
                                             ("check_series", "last_outcome", "last_error_category")):
                if db.execute(f"SELECT EXISTS(SELECT 1 FROM {table} WHERE {category} IN (?, ?) "
                              f"AND {outcome} <> 'infrastructure')", ADDRESS_EVENTS).fetchone()[0]:
                    raise ValueError("преобразование применимо только к инфраструктурным событиям")
            for table, column, fallback in ADDRESS_COLUMNS:
                db.execute(f"UPDATE {table} SET {column}=? WHERE {column} IN (?, ?)",
                           (fallback, *ADDRESS_EVENTS))
            verify_database(db)
            db.commit()
        with directory(converted.parent) as source, file_in(source, DATABASE) as data:
            write_file(stage, DATABASE, data, owner=account())
        check_state_identity(state_fd)
        reject_sidecars(state_fd)
        if expected != record_files(state_fd, STATE_FILES + SIDECARS):
            raise ValueError("рабочие данные изменились до преобразования категорий")
        os.replace(DATABASE, DATABASE, src_dir_fd=stage, dst_dir_fd=state_fd)
        os.fsync(state_fd)
    print("Категории преобразованы для v0.4.0. Измерения и счётчики сохранены.", flush=True)


def backup_state(release, *, legacy_normalize=None, require_database=True):
    with tempfile.TemporaryDirectory(dir=BACKUPS, prefix=".pending-") as work, state_access() as (state_fd, config_fd):
        snapshot = Path(work) / "snapshot"
        snapshot.mkdir(mode=0o700)
        expected = record_files(state_fd, STATE_FILES + SIDECARS)
        stage_state(state_fd, config_fd, snapshot, require_database=require_database)
        check_state_identity(state_fd)
        saved = publish_backup(snapshot, release)
        if legacy_normalize is not None and (saved / DATABASE).is_file():
            with db_connection(saved / DATABASE, "ro") as db:
                needs_normalization = legacy_address_count(db) > 0
            if needs_normalization and not legacy_normalize:
                raise ValueError("для отката на v0.4.0 требуется --normalize-address-events")
            if needs_normalization:
                normalize_legacy_database(saved, state_fd, expected)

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


def unit_identity(unit, release):
    properties = ("Id", "ActiveState", "SubState", "MainPID", "ExecMainStartTimestampMonotonic",
                  "InvocationID", "ControlGroup", "FragmentPath")
    result = subprocess.run(("systemctl", "show", unit, *(f"--property={key}" for key in properties)),
                            capture_output=True, text=True, timeout=5, check=True)
    view = dict(line.split("=", 1) for line in result.stdout.splitlines())
    pid = int(view.get("MainPID", 0))
    if (view.get("Id") != unit or view.get("ActiveState") != "active"
            or view.get("SubState") != "running" or pid <= 1
            or view.get("FragmentPath") != str(SYSTEMD / unit)
            or not re.fullmatch(r"[0-9a-f]{32}", view.get("InvocationID", ""))
            or not view.get("ControlGroup")):
        raise ValueError(f"{unit}: systemd не подтверждает работающий экземпляр")
    process = Path("/proc") / str(pid)
    stat_fields = (process / "stat").read_text().rsplit(")", 1)[1].split()
    start_ticks = int(stat_fields[19])
    started_us = int(view["ExecMainStartTimestampMonotonic"])
    if started_us <= 0 or abs(start_ticks / os.sysconf("SC_CLK_TCK") - started_us / 1e6) > 3:
        raise ValueError(f"{unit}: время запуска процесса отличается от systemd")
    groups = {line.split(":", 2)[2] for line in (process / "cgroup").read_text().splitlines()}
    if view["ControlGroup"] not in groups:
        raise ValueError(f"{unit}: процесс находится в другом cgroup")
    executable = release / "bin" / unit.removesuffix(".service")
    if not os.path.samefile(process / "exe", executable) or not os.path.samefile(process / "cwd", STATE):
        raise ValueError(f"{unit}: исполняемый файл или рабочий каталог отличается")
    args = os.fsdecode((process / "cmdline").read_bytes()).rstrip("\0").split("\0")
    if process_arg(args, "-state-dir") != str(STATE):
        raise ValueError(f"{unit}: используется другой каталог состояния")
    if unit == UNITS[0]:
        verify_watcher_lock(process)
    return (pid, start_ticks, view["InvocationID"]), args


def process_arg(args, name):
    hits = [index for index, value in enumerate(args) if value == name]
    if len(hits) != 1 or hits[0] + 1 == len(args):
        raise ValueError(f"не удалось подтвердить аргумент {name}")
    return args[hits[0] + 1]


def verify_watcher_lock(process):
    lease = STATE / "watch.lock"
    with directory(STATE, account(), 0o700) as fd, file_in(fd, lease.name, account()):
        for item in (process / "fd").iterdir():
            try:
                if os.path.samefile(item, lease):
                    locks = (process / "fdinfo" / item.name).read_text().splitlines()
                    if any(re.match(r"lock:\s+\d+: FLOCK\s+ADVISORY\s+WRITE\s", line) for line in locks):
                        return
            except FileNotFoundError:
                continue
    raise ValueError("планировщик не удерживает блокировку каталога состояния")


def watch_confirmation(pid, args):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(1)
        client.connect(str(STATE / "watch.sock"))
        peer = client.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        peer_pid, peer_uid, _ = struct.unpack("3i", peer)
        if (peer_pid, peer_uid) != (pid, account()[0]):
            raise ValueError("Unix-сокет принадлежит другому экземпляру планировщика")
        with client.makefile("rb") as response:
            confirmed = json.loads(response.read(16384))
    if (confirmed.get("subscription") != process_arg(args, "-subscription") or confirmed.get("reload_error")
            or confirmed.get("xray_path") != process_arg(args, "-xray")):
        raise ValueError("планировщик не подтвердил подписку, настройки или путь Xray")
    settings = confirmed["settings"]
    with directory(STATE, account(), 0o700) as fd, file_in(
            fd, "monitor-settings.json", account(), optional=True) as saved:
        if saved is not None:
            current = json.loads(saved.read(16384))
            if current["revision"] != confirmed["revision"] or current["settings"] != settings:
                raise ValueError("планировщик ещё не подтвердил сохранённую ревизию")
        elif confirmed["revision"]:
            raise ValueError("планировщик подтвердил отсутствующую ревизию")
    return confirmed


def web_readiness(args, confirmation, *, fresh_state=False):
    address = process_arg(args, "-listen")
    origin = urlsplit(f"http://{address}")
    conn = http.client.HTTPConnection(origin.hostname, origin.port, timeout=3)
    try:
        conn.request("GET", "/", headers={"Host": address})
        response = conn.getresponse()
        if response.status != 200 or "text/html" not in response.headers.get("Content-Type", ""):
            raise ValueError("веб-панель не вернула HTML")
        if b"HomeVPN Monitor" not in response.read(65536):
            raise ValueError("веб-панель вернула другой документ")
        api = {}
        for path in ("/api/settings", "/api/snapshot"):
            conn.request("GET", path, headers={"Host": address})
            response = conn.getresponse()
            payload = json.loads(response.read(32 << 20))
            if (path == "/api/snapshot" and fresh_state and response.status == 503
                    and payload.get("error_category") == "storage_missing"):
                return "панель ожидает первого импорта"
            if response.status != 200:
                raise ValueError(f"{path}: HTTP {response.status}")
            api[path] = payload
        if not isinstance(api["/api/snapshot"]["nodes"], list):
            raise ValueError("веб-панель не вернула числовой снимок")
        if confirmation is not None:
            monitoring = api["/api/settings"]["monitoring"]
            if monitoring["state"] != "applied" or monitoring["applied"]["revision"] != confirmation["revision"]:
                raise ValueError("веб-панель не видит подтверждённую ревизию планировщика")
        return "веб-панель и снимок доступны"
    finally:
        conn.close()


def state_observations(start_ns, subscription):
    # SQLite открывает процесс пользователя сервиса. В stdout передаются только счётчики.
    helper = """
import json, sqlite3, sys
from pathlib import Path
database, subscription, start = sys.argv[1:]
with sqlite3.connect(Path(database).as_uri() + '?mode=ro', uri=True, timeout=2) as db:
    db.execute('PRAGMA query_only=ON')
    nodes = db.execute('SELECT count(*) FROM nodes WHERE subscription_name=? AND active=1',
                       (subscription,)).fetchone()[0]
    present = db.execute('SELECT EXISTS(SELECT 1 FROM subscriptions WHERE name=?)',
                         (subscription,)).fetchone()[0]
    observations = db.execute('''SELECT EXISTS(SELECT 1 FROM measurements m
        JOIN check_series s ON s.id=m.series_id
        WHERE m.checked_at_ns>=? AND s.subscription_name=?)''', (int(start), subscription)).fetchone()[0]
    print(json.dumps([nodes, present, observations]))
"""
    return json.loads(run_state_python(helper, subscription, str(start_ns)))


def run_state_python(code, *args):
    uid, gid = account()
    result = subprocess.run(("/usr/bin/python3", "-I", "-c", code, str(STATE / DATABASE), *args),
                            capture_output=True, text=True, user=uid, group=gid, extra_groups=[],
                            timeout=5, check=False)
    if result.returncode:
        raise ValueError("не удалось проверить состояние SQLite от имени пользователя сервиса")
    return result.stdout

def verify_xray(path):
    uid, gid = account()
    env = {key: value for key, value in os.environ.items()
           if key.upper().replace(".", "_") not in {"XRAY_LOCATION_CONFDIR", "XRAY_BROWSER_DIALER"}}
    result = subprocess.run((path, "run", "-test", "-config", "stdin:"),
                            input='{"outbounds":[{"protocol":"blackhole"}]}\n',
                            text=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                            env=env, user=uid, group=gid, extra_groups=[], timeout=10)
    if result.returncode:
        raise ValueError("проверочный запуск Xray завершился ошибкой")


EXTERNAL_PROBE_ERRORS = {"timeout", "https_request", "http_status", "tls",
                         "address_blocked", "address_unresolved", "network"}


def cycle_readiness(unit_identity, start_ns, subscription):
    pid, _, invocation = unit_identity
    result = subprocess.run(("journalctl", "--no-pager", "-q", "-o", "cat", "-n", "16",
                             f"_SYSTEMD_INVOCATION_ID={invocation}", f"_PID={pid}"),
                            capture_output=True, text=True, timeout=5, check=True)
    for line in reversed(result.stdout.splitlines()):
        try:
            cycle = json.loads(line)
        except json.JSONDecodeError:
            continue
        if not isinstance(cycle, dict) or "active" not in cycle or cycle.get("status") == "cancelled":
            continue
        _, present, observations = state_observations(start_ns, subscription)
        categories = cycle.get("categories", {})
        if not present and "subscription_not_found" in categories:
            return "без подписки"
        if cycle["status"] == "skipped" and cycle.get("control_error") in EXTERNAL_PROBE_ERRORS:
            return "контрольная цель недоступна, измерения отложены"
        if cycle["status"] != "complete":
            raise ValueError("новый цикл планировщика завершился внутренней ошибкой")
        if cycle.get("stored", 0) > 0 and not observations:
            raise ValueError("новый цикл сообщил о записи без новых измерений SQLite")
        if cycle["active"] == 0:
            return "без активных узлов"
        handled = {"control_failed", "unsupported_vless", "xray_config"} | EXTERNAL_PROBE_ERRORS
        if cycle.get("stored", 0) == 0 or ((cycle["infrastructure"] or cycle["unsupported"])
                and not (cycle["success"] or cycle["failure"]) and set(categories) - handled):
            raise ValueError("в новом цикле наблюдаются только внутренние ошибки")
        return "новый цикл и измерения подтверждены"
    return None


def start_and_check(active, release):
    start_ns = time.time_ns()
    if not active:
        return
    fresh_state = UNITS[0] not in active and not (STATE / DATABASE).exists()
    systemctl("start", *active)
    startup = time.monotonic() + 15
    while True:
        try:
            evidence = {unit: unit_identity(unit, release) for unit in active}
            identity, args = evidence[UNITS[0]] if UNITS[0] in evidence else (None, None)
            confirmed = watch_confirmation(identity[0], args) if identity else None
            if UNITS[1] in evidence:
                web_state = web_readiness(evidence[UNITS[1]][1], confirmed, fresh_state=fresh_state)
            break
        except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError, http.client.HTTPException) as error:
            if time.monotonic() >= startup:
                reason = str(error) if isinstance(error, ValueError) and type(error) is ValueError else type(error).__name__
                raise ValueError(f"службы не готовы: {reason}") from error
            time.sleep(0.25)
    if not confirmed:
        print(f"Готовность: {web_state}. Планировщик был выключен.", flush=True)
        return
    verify_xray(confirmed["xray_path"])
    nodes, _, _ = state_observations(start_ns, confirmed["subscription"])
    settings = confirmed["settings"]
    # Сначала поочерёдная проверка конфигураций, затем проверки VPN группами.
    interval = settings["interval_ns"] / 1e9
    timeout = settings["timeout_ns"] / 1e9
    parallel = settings["parallelism"]
    budget = min(900, max(20, interval + (nodes + math.ceil(nodes / parallel) + 2) * timeout + 10))
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        for unit, (expected, _) in evidence.items():
            if unit_identity(unit, release)[0] != expected:
                raise ValueError(f"{unit}: экземпляр сменился во время проверки готовности")
        state = cycle_readiness(identity, start_ns, confirmed["subscription"])
        if state is not None:
            print(f"Готовность планировщика: {state}.", flush=True)
            return
        time.sleep(0.5)
    print("Службы запущены. Новый цикл ещё не подтверждён в пределах времени проверки.", flush=True)


def with_stopped_services(action):
    active = active_services()
    try:
        stop_services()
        return action()
    finally:
        start_services(active)


def change_release(previous, release, *, normalize=False):
    installed_build(release)
    require_compatible_rollback(release, normalize)
    restrict_env()
    if previous == release:
        print(release.name)
        return
    active = active_services()
    had_database = (STATE / DATABASE).is_file()
    switched = False
    try:
        stop_services()
        legacy = normalize if release.name == LEGACY_ADDRESS_RELEASE else None
        backup_state(previous, legacy_normalize=legacy, require_database=had_database)
        switched = True
        activate(release)
        start_and_check(active, release)
    except BaseException:
        if switched:
            stop_services()
            backup_state(release, require_database=had_database)
            require_compatible_rollback(previous, False)
            activate(previous)
        start_services(active)
        raise
    print(release.name)


def install_snapshot(snapshot, state_fd, config_fd, expected_state=None):
    """Prepare complete files in trusted same-filesystem staging directories."""
    check_state_identity(state_fd)
    reject_sidecars(state_fd)
    with directory(snapshot) as source, tempfile.TemporaryDirectory(dir=STATE.parent) as state_work, \
            tempfile.TemporaryDirectory(dir=CONFIG) as config_work, directory(Path(state_work)) as state_stage, \
            directory(Path(config_work)) as config_stage:
        if os.fstat(state_stage).st_dev != os.fstat(state_fd).st_dev:
            raise ValueError("state directory and its parent must share a filesystem")
        prepared = set()
        for name in STATE_FILES + (ENV,):
            target = config_stage if name == ENV else state_stage
            with file_in(source, name, optional=name != ENV) as member:
                if member is not None:
                    write_file(target, name, member, owner=ROOT if name == ENV else account())
                    prepared.add(name)
        check_state_identity(state_fd)
        reject_sidecars(state_fd)
        if expected_state is not None and expected_state != record_files(state_fd, STATE_FILES + SIDECARS):
            raise ValueError("working state changed before restore")
        for name in STATE_FILES + (ENV,):
            staging, target = (config_stage, config_fd) if name == ENV else (state_stage, state_fd)
            if name in prepared:
                os.replace(name, name, src_dir_fd=staging, dst_dir_fd=target)
            elif inspect(target, name) is not None:
                os.unlink(name, dir_fd=target)
        os.fsync(state_fd)
        os.fsync(config_fd)
        reject_sidecars(state_fd)
        check_state_identity(state_fd)


def mark_restore(work, active):
    marker = work / "marker"
    marker.mkdir(mode=0o700)
    # The checkpoint stays in the root-private work directory, including
    # after a committed restore until the original service set has started.
    data = {"work": work.name, "active": active}
    with directory(marker) as fd:
        file_fd = os.open("transaction.json", os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                          0o600, dir_fd=fd)
        with os.fdopen(file_fd, "w") as file:
            json.dump(data, file)
            file.flush()
            os.fsync(file.fileno())
        os.fsync(fd)
    fsync_path(work)
    marker.rename(BACKUPS / PENDING)
    fsync_path(BACKUPS)


def clear_restore():
    # Rename the whole marker atomically. An empty pending directory must
    # never survive a crash between removing its metadata and removing it.
    with tempfile.TemporaryDirectory(dir=BACKUPS) as discard:
        (BACKUPS / PENDING).rename(Path(discard) / "completed")
        fsync_path(BACKUPS)


def pending_restore():
    with directory(BACKUPS, ROOT, 0o700) as backups:
        return inspect(backups, PENDING) is not None


def require_restore_guard():
    # PID 1 checks this path before starting either unit, including at boot
    # after power loss in the middle of a multi-file replacement.
    for unit in UNITS:
        with directory(SYSTEMD) as systems, file_in(systems, unit, modes=(0o644,)) as service:
            condition = f"ConditionPathExists=!{BACKUPS / PENDING}".encode()
            if condition not in service.read().splitlines():
                raise ValueError("installed systemd units do not support interrupted restore recovery")


def recover_restore():
    with directory(BACKUPS / PENDING, ROOT, 0o700) as pending, file_in(pending, "transaction.json") as data:
        record = json.load(data)
    if not re.fullmatch(r"\.restore-[a-zA-Z0-9_]+", record["work"]) or any(unit not in UNITS for unit in record["active"]):
        raise ValueError("invalid restore checkpoint metadata")
    work = BACKUPS / record["work"]
    stop_services()
    with state_access() as (state_fd, config_fd):
        install_snapshot(work / "previous", state_fd, config_fd)
        clear_restore()
    start_services(record["active"])
    shutil.rmtree(work)
    fsync_path(BACKUPS)
    print("Interrupted restore rolled back.")


def restore(source, release):
    require_restore_guard()
    # mkdtemp is intentionally retained if automatic rollback cannot finish.
    work = Path(tempfile.mkdtemp(dir=BACKUPS, prefix=".restore-"))
    previous, inbound = work / "previous", work / "incoming"
    previous.mkdir(mode=0o700)
    inbound.mkdir(mode=0o700)
    active = []
    stopping = False
    committing = False
    completed = False
    try:
        stage_backup(source, inbound)
        active = active_services()
        stopping = True
        stop_services()
        with state_access() as (state_fd, config_fd):
            expected = record_files(state_fd, STATE_FILES + SIDECARS)
            stage_state(state_fd, config_fd, previous, require_database=False)
            if (previous / DATABASE).is_file():
                with tempfile.TemporaryDirectory(dir=BACKUPS, prefix=".pending-") as temporary:
                    backup = Path(temporary) / "snapshot"
                    shutil.copytree(previous, backup)
                    publish_backup(backup, release)
            mark_restore(work, active)
            committing = True
            install_snapshot(inbound, state_fd, config_fd, expected)
            clear_restore()
        start_and_check(active, release)
        completed = True
    except BaseException:
        if committing and not pending_restore():
            stop_services()
            backup_state(release)
            print("Восстановленные данные и новые измерения сохранены. Службы остановлены.",
                  file=sys.stderr, flush=True)
        elif pending_restore():
            recover_restore()
        elif stopping:
            start_services(active)
        raise
    finally:
        if not pending_restore() and work.exists() and (not committing or completed):
            shutil.rmtree(work)
            fsync_path(BACKUPS)


@contextlib.contextmanager
def maintenance_lock():
    with directory(LOCKDIR) as locks:
        name = "homevpn-admin.lock"
        mode = os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        try:
            fd = os.open(name, mode | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=locks)
        except FileExistsError:
            info = inspect(locks, name)
            if info is None:
                raise ValueError("maintenance lock changed while opening")
            check_file(info, name, ROOT, (0o600,))
            fd = os.open(name, mode, dir_fd=locks)
        try:
            check_file(os.fstat(fd), name, ROOT, (0o600,))
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        except BlockingIOError as error:
            if error.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
                raise ValueError("HomeVPN maintenance or watcher lock is busy") from error
            raise
        finally:
            os.close(fd)


def interrupted(_signum, _frame):
    raise InterruptedError("maintenance interrupted")


def admin():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("install", "update", "backup", "uninstall", "recover"):
        commands.add_parser(name)
    rollback = commands.add_parser("rollback")
    rollback.add_argument("release")
    rollback.add_argument("--normalize-address-events", action="store_true")
    commands.add_parser("restore").add_argument("directory", type=Path)
    args = parser.parse_args()
    if os.geteuid() != 0 or not Path("/run/systemd/system").is_dir():
        parser.exit(1, "Run this command as root on the target system with systemd.\n")
    os.umask(0o077)
    signal.signal(signal.SIGTERM, interrupted)
    source = Path(__file__).absolute().parent
    # The one intentional symlink is the root-owned selected release.
    if source == CURRENT:
        source = current_release()
    try:
        with maintenance_lock():
            with directory(BACKUPS.parent) as parent:
                pending = inspect(parent, BACKUPS.name) is not None and pending_restore()
            if args.action == "recover":
                if not pending:
                    raise ValueError("no interrupted restore to recover")
                recover_restore()
                return
            if pending:
                raise ValueError("interrupted restore found; run homevpn-admin recover")
            if args.action == "install":
                initial_install(source)
                return
            previous = current_release()
            if args.action == "update":
                change_release(previous, stage_release(source))
            elif args.action == "rollback":
                if not RELEASE_ID.fullmatch(args.release):
                    raise ValueError("unknown installed release")
                change_release(previous, RELEASES / args.release, normalize=args.normalize_address_events)
            elif args.action == "backup":
                restrict_env()
                with_stopped_services(lambda: backup_state(previous))
            elif args.action == "restore":
                restrict_env()
                restore(args.directory.absolute(), previous)
            elif args.action == "uninstall":
                systemctl("disable", "--now", *UNITS)
                with directory(SYSTEMD) as units:
                    for unit in UNITS:
                        if inspect(units, unit) is not None:
                            os.unlink(unit, dir_fd=units)
                    os.fsync(units)
                systemctl("daemon-reload")
                with directory(APP):
                    shutil.rmtree(APP)
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError) as error:
        parser.exit(1, f"Maintenance failed ({type(error).__name__}): {error}\n")


if __name__ == "__main__":
    admin()
