"""Проверки быстрого установщика в одноразовой Ubuntu с systemd."""
import hashlib
import io
import json
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from lifecycle import (
    CURRENT, DB, ENV, ROOT, STATE, TARGET, UNITS, confirm, observations, output,
    prepare_https_fixture, release_id, request, run, settings, successes, wait_for,
)

INSTALLER = ROOT / "installer.sh"
DOWNLOADS = ROOT / "downloads"
XRAY = Path("/opt/xray-core/v26.11.9/xray")


def install(*flags, archives=DOWNLOADS, success=True):
    result = subprocess.run(
        ["bash", INSTALLER, "--archive-dir", archives, *flags], stdin=subprocess.DEVNULL,
        capture_output=True, text=True, timeout=220,
    )
    if success:
        if result.returncode:
            print(result.stdout, result.stderr, flush=True)
        result.check_returncode()
        return result.stdout
    assert result.returncode != 0, result.stdout
    return result.stderr


def reject_archive(archive, output_dir, version, commit, arch):
    result = subprocess.run(
        ["python3", "-I", ROOT / "install-archive.py", "app", archive, output_dir, version, commit, arch],
        capture_output=True, timeout=15,
    )
    assert result.returncode == 1 and not output_dir.exists()


def check_archives():
    source = next(DOWNLOADS.glob("*.tar.gz"))
    prefix = source.name.removesuffix(".tar.gz")
    version, commit, arch = (ROOT / "initial/BUILD").read_text().splitlines()
    with tempfile.TemporaryDirectory(dir=ROOT) as temp:
        path = Path(temp)
        path.chmod(0o755)
        fake = path / source.name
        fake.write_bytes(b"unfinished download")
        fake.chmod(0o644)
        assert "SHA-256" in install(archives=path, success=False)
        out = path / prefix
        reject_archive(source, out, "v0.0.0", commit, arch)
        reject_archive(source, out, version, "0" * 40, arch)
        reject_archive(source, out, version, commit, "arm64" if arch == "amd64" else "amd64")
        for kind in ("traversal", "absolute", "symlink", "hardlink", "duplicate"):
            with tarfile.open(source, "r:gz") as valid, tarfile.open(fake, "w:gz") as changed:
                for member in valid:
                    changed.addfile(member, valid.extractfile(member) if member.isreg() else None)
                name = {"traversal": f"{prefix}/../outside", "absolute": "/tmp/outside",
                        "duplicate": f"{prefix}/BUILD"}.get(kind, f"{prefix}/licenses/fake")
                injected = tarfile.TarInfo(name)
                if kind in {"symlink", "hardlink"}:
                    injected.type = tarfile.SYMTYPE if kind == "symlink" else tarfile.LNKTYPE
                    injected.linkname = "/tmp/outside"
                    changed.addfile(injected)
                else:
                    injected.size = 4
                    changed.addfile(injected, io.BytesIO(b"fake"))
            reject_archive(fake, out, version, commit, arch)
        assert not CURRENT.exists() and not STATE.exists()


def fresh():
    assert "интерактивная консоль" in install("--setup", success=False)
    assert "приватный числовой IP" in install("--listen", "8.8.8.8:8080", success=False)
    check_archives()
    log = install("--listen", "127.0.0.1:18080")
    assert "Планировщик ожидает первую подписку" in log
    assert not DB.exists() and XRAY.is_file()
    assert output(XRAY, "version").startswith("Xray 26.11.9 ")
    assert output("systemctl", "is-enabled", UNITS[1]) == "enabled"
    assert output("systemctl", "is-active", UNITS[1]) == "active"
    assert subprocess.run(["systemctl", "is-enabled", "--quiet", UNITS[0]]).returncode
    assert b"HomeVPN Monitor" in request("/")
    settings()
    assert not DB.exists()
    stored = ENV.read_bytes()
    assert "Найдены настройки или данные" in install(success=False)
    assert ENV.read_bytes() == stored and not DB.exists()
    # Запускаем синтетическую HTTPS-службу, сохраняя начальную установку и официальный Xray.
    prepare_https_fixture("127.0.0.1:18080")
    ENV.write_text(ENV.read_text().replace("HOMEVPN_XRAY=/fixture/xray", f"HOMEVPN_XRAY={XRAY}"))
    run("systemctl", "restart", UNITS[1])
    view = wait_for(settings, "настройки перед первым импортом")
    imported = json.loads(request("/api/settings/subscription", {"url": TARGET + "/subscription"}, view["csrf_token"]))
    assert imported["accepted"] == 1
    run("systemctl", "enable", "--now", UNITS[0])
    wait_for(confirm, "подтверждение настроек после первого импорта")
    wait_for(lambda: successes() >= 1, "первое измерение после установки", 45)
    print("Быстрая установка, безопасная распаковка и первый импорт через панель проверены.", flush=True)


def update():
    legacy = ROOT / "published"
    assert release_id(legacy).startswith("v0.4.0-")
    run(legacy / "homevpn-admin", "install")
    prepare_https_fixture()
    result = run("runuser", "-u", "homevpn", "--", "env", "SSL_CERT_FILE=/fixture/cert.pem",
                 CURRENT / "bin/homevpn-import", "-state-dir", STATE, "-xray", ROOT / "xray",
                 "-url-file", "-", input=TARGET + "/subscription\n", stdout=subprocess.PIPE)
    assert json.loads(result.stdout)["report"]["accepted"] == 1
    run("systemctl", "enable", "--now", *UNITS)
    wait_for(lambda: successes() >= 1, "измерение опубликованной v0.4.0", 45)
    before = observations()
    initial_env = ENV.read_bytes()
    initial_xray = hashlib.sha256((ROOT / "xray").read_bytes()).digest()
    assert "Найдены настройки или данные" in install(success=False)
    assert "Уберите --listen и --setup" in install("--update", "--listen", "127.0.0.1:8080", success=False)
    assert "Прежние параметры запуска сохранены" in install("--update")
    assert CURRENT.resolve().name == release_id(ROOT / "initial")
    assert ENV.read_bytes() == initial_env
    assert hashlib.sha256((ROOT / "xray").read_bytes()).digest() == initial_xray
    assert not XRAY.exists()
    assert set(before) <= set(observations()) and len(observations()) > len(before)
    assert confirm() and json.loads(request("/api/snapshot"))["summary"]["active"] == 1
    with sqlite3.connect(DB.as_uri() + "?mode=ro", uri=True) as db:
        assert db.execute("PRAGMA user_version").fetchone() == (2,)
        assert db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        assert db.execute("PRAGMA foreign_key_check").fetchall() == []
    print("Быстрое обновление опубликованной v0.4.0 сохраняет Xray, конфигурацию и историю.", flush=True)


if __name__ == "__main__":
    {"fresh": fresh, "update": update}[sys.argv[1]]()
