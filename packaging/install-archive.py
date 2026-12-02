"""Проверки, встраиваемые в быстрый установщик."""
import http.client
import ipaddress
import os
import re
import shutil
import stat
import sys
import tarfile
import time
import zipfile
from pathlib import Path
from urllib.parse import urlsplit

LIMIT = 256 << 20
TAR_TYPES = {tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE}
BINS = {"homevpn-import", "homevpn-monitor", "homevpn-status", "homevpn-watch", "homevpn-web"}
UNITS = {"homevpn-watch.service", "homevpn-web.service"}
FILES = {"BUILD", "homevpn-admin", "homevpn.env", "INSTALL.md", "RELEASE.md", "LICENSE", "DEPENDENCIES"}
DIRECTORIES = {"bin", "licenses", "systemd"}


def require(condition):
    if not condition:
        raise ValueError()


def member_path(name):
    parts = name.split("/")
    require(all(part not in ("", ".", "..") and re.fullmatch(r"[a-zA-Z0-9._+@-]+", part) for part in parts))
    return tuple(parts)


def elf(stream, arch):
    header = stream.read(20)
    machine = {"amd64": 62, "arm64": 183}[arch]
    require(header[:6] == b"\x7fELF\x02\x01" and len(header) == 20
            and int.from_bytes(header[18:20], "little") == machine)


def copy_archive(path):
    # Локальный каталог может быть доступен другим пользователям. Читаем
    # ограниченный объём из обычного файла, открытого без перехода по ссылке.
    def open_regular(name, flags):
        return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK)

    with open(path, "rb", opener=open_regular) as source:
        metadata = os.fstat(source.fileno())
        require(stat.S_ISREG(metadata.st_mode) and metadata.st_size <= LIMIT)
        remaining = LIMIT
        while remaining:
            block = source.read(min(remaining, 1 << 20))
            if not block:
                return
            sys.stdout.buffer.write(block)
            remaining -= len(block)
        require(not source.read(1))


def app(source, output, version, commit, arch):
    root = Path(output)
    with tarfile.open(source, "r:gz") as archive:
        members = {}
        total = 0
        for member in archive:
            parts = member_path(member.name)
            require(parts[0] == root.name and member.type in TAR_TYPES and member.sparse is None)
            rel = parts[1:]
            require(rel not in members and len(members) < 2048)
            total += member.size
            require(total <= LIMIT)
            if not rel:
                require(member.isdir())
            elif len(rel) == 1:
                require(rel[0] in (DIRECTORIES if member.isdir() else FILES))
            elif rel[0] == "bin":
                require(len(rel) == 2 and rel[1] in BINS and member.isreg())
            elif rel[0] == "systemd":
                require(len(rel) == 2 and rel[1] in UNITS and member.isreg())
            else:
                require(rel[0] == "licenses")
            members[rel] = member

        expected = {()} | {(name,) for name in FILES | DIRECTORIES}
        expected |= {("bin", name) for name in BINS} | {("systemd", name) for name in UNITS}
        require(expected <= members.keys())
        for rel in members:
            if rel:
                require(rel[:-1] in members and members[rel[:-1]].isdir())
        with archive.extractfile(members[("BUILD",)]) as build:
            require(build.read(1024) == f"{version}\n{commit}\n{arch}\n".encode("ascii"))
        for name in BINS:
            with archive.extractfile(members[("bin", name)]) as binary:
                elf(binary, arch)
        # Владельцы, права и ссылки из архива не наследуются.
        for rel, member in sorted(members.items()):
            path = root.joinpath(*rel)
            if member.isdir():
                path.mkdir()
                path.chmod(0o755)
            else:
                with archive.extractfile(member) as original, path.open("xb") as target:
                    shutil.copyfileobj(original, target)
                path.chmod(0o755 if rel[0] in {"bin", "homevpn-admin"} else 0o644)


def xray(source, output, arch):
    with zipfile.ZipFile(source) as archive:
        members = archive.infolist()
        names = {member.filename for member in members}
        require(len(members) == len(names) and names == {"xray", "LICENSE", "README.md", "geoip.dat", "geosite.dat"})
        require(sum(member.file_size for member in members) <= LIMIT)
        require(all(stat.S_IFMT(member.external_attr >> 16) in (0, stat.S_IFREG) for member in members))
        with archive.open("xray") as binary:
            elf(binary, arch)
        path = Path(output)
        with archive.open("xray") as binary, path.open("xb") as out:
            shutil.copyfileobj(binary, out)
        path.chmod(0o755)


def listen(value):
    match = re.fullmatch(r"(?:([0-9.]+)|\[([a-fA-F0-9:]+)\]):([0-9]{1,5})", value)
    require(match is not None)
    address = ipaddress.ip_address(match[1] or match[2])
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    ranges = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
    require(address.is_loopback or any(address in ipaddress.ip_network(net) for net in ranges))
    port = int(match[3])
    require(1024 <= port <= 65535)
    host = f"[{address}]" if address.version == 6 else str(address)
    print(f"{host}:{port}")


def trusted(directory, executable=None):
    info = Path(directory).lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022)
    if executable:
        info = Path(executable).lstat()
        require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and not info.st_mode & 0o022)


def set_listen(config, address):
    path = Path(config)
    info = path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0 and info.st_nlink == 1
            and stat.S_IMODE(info.st_mode) == 0o600)
    data = path.read_text()
    original = "HOMEVPN_LISTEN=127.0.0.1:8080\n"
    require(data.count(original) == 1)
    staged = path.with_name("homevpn.env.install")
    with staged.open("x") as work:
        work.write(data.replace(original, f"HOMEVPN_LISTEN={address}\n"))
    staged.replace(path)


def web(address):
    url = urlsplit(address)
    for _ in range(30):
        conn = http.client.HTTPConnection(url.hostname, url.port, timeout=1)
        try:
            conn.request("GET", "/")
            response = conn.getresponse()
            if response.status == 200 and b"HomeVPN Monitor" in response.read(65536):
                return
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()
        time.sleep(0.25)
    raise ValueError()


if __name__ == "__main__":
    try:
        {"app": app, "xray": xray, "copy": copy_archive, "listen": listen, "trusted": trusted, "set-listen": set_listen,
         "web": web}[sys.argv[1]](*sys.argv[2:])
    except (ValueError, KeyError, TypeError, OSError, tarfile.TarError, zipfile.BadZipFile):
        sys.exit(1)
