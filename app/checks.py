"""Проверки, доступность сервисов и обновление данных."""
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
import ipaddress
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile
from urllib.parse import urlsplit

import engine as e

REPO = "https://raw.githubusercontent.com/Flowseal/zapret-discord-youtube/main/.service/"
CURL = ["/usr/bin/curl", "-q", "--silent", "--globoff", "--connect-timeout", "4"]
DROP = {"user": 65534, "group": 65534, "extra_groups": []} if os.geteuid() == 0 else {}


def fetch(filename, limit=8*1024*1024, timeout=25):
    result = sp.run(CURL + ["--fail", "--show-error", "--proto", "=https", "--max-time", str(timeout),
                            "--max-filesize", str(limit), REPO + filename],
                    capture_output=True, timeout=timeout+3, cwd="/", **DROP)
    if result.returncode or not 0 < len(result.stdout) <= limit:
        raise RuntimeError(f"Не удалось получить {filename} с GitHub (curl {result.returncode}).")
    return result.stdout.decode("utf-8-sig").strip()


def version(auto):
    latest = fetch("version.txt", 256, 4 if auto else 15)
    if not re.fullmatch(r"v?\d+(\.\d+){1,3}([a-zA-Z0-9._-]{0,40})?", latest):
        raise ValueError("Неизвестный формат версии Flowseal.")
    if not auto or latest.lstrip("v") != "2.0.0":
        print(f"Основа порта — Flowseal 2.0.0. Версия в репозитории — {latest}.")
        print("https://github.com/Flowseal/zapret-discord-youtube/releases")
        print("Windows-сборка не устанавливается поверх Linux-порта.")


def ipset(restore):
    backup = e.IPSET.with_suffix(".txt.bak")
    data = backup.read_text(encoding="utf-8") if restore else fetch("ipset-service.txt")
    lines = []
    for line in data.splitlines():
        net = line.split("#", 1)[0].strip()
        if net:
            parsed = ipaddress.ip_network(net, strict=False)
            if parsed.prefixlen == 0:
                raise ValueError("Сеть с префиксом /0 в IPSet отклонена.")
            lines.append(str(parsed))
    if not lines or (not restore and len(lines) < 100):
        raise ValueError("Список пустой или неполный, обновление отменено.")
    if not restore:
        e.atomic(backup, e.IPSET.read_bytes())
    return ("\n".join(lines) + "\n").encode()


def hosts():
    local = Path("/etc/hosts").read_text(encoding="utf-8", errors="replace")
    existing = {tuple(line.split("#")[0].lower().split()) for line in local.splitlines()}
    missing = []
    for line in fetch("hosts", 1024*1024).splitlines():
        row = tuple(line.split("#")[0].lower().split())
        if len(row) < 2:
            continue
        ipaddress.ip_address(row[0])
        if not all(re.fullmatch(r"[a-z0-9.-]+", host) for host in row[1:]):
            raise ValueError("Неверная запись в файле hosts.")
        if row not in existing:
            missing.append(" ".join(row))
    print(f"Новых или отличающихся строк — {len(missing)}. Системный /etc/hosts оставлен без изменений.")
    if missing:
        print("\n".join(missing))


def output(*args):
    try:
        p = sp.run(args, capture_output=True, timeout=5)
        if p.returncode == 0:
            return p.stdout.decode(errors="replace").strip()
    except (OSError, sp.TimeoutExpired):
        pass
    return ""


def diagnose(cfg):
    print(f"Каталог  {e.BASE}    Настройки  {e.ETC}")
    print(f"Ядро  {output('uname', '-r')}")
    try:
        print("Выбранный брандмауэр  " + ", ".join(e.backends(cfg)))
    except (OSError, RuntimeError, sp.SubprocessError) as err:
        print(f"[?] Брандмауэр  {err}")
    if e.STATE.is_file():
        print("Активные правила  " + e.STATE.read_text().strip())
    print("Служба  " + (output("systemctl", "is-active", e.UNIT) or "не активна или systemd недоступен"))
    owner, count = e.queue_info()
    print(f"NFQUEUE 20472    PID {owner}    Счётчик пакетов {count}" if owner else
          "NFQUEUE 20472    нет активного обработчика")
    params = Path("/proc/sys/net/ipv4/tcp_timestamps")
    if params.is_file():
        value = params.read_text().strip()
        print("TCP timestamps  " + ("включены" if value in ("1", "2") else "выключены. Команда для включения — zapret-dy timestamps"))
    variables = [k for k, v in os.environ.items() if k.lower() in ("all_proxy", "http_proxy", "https_proxy") and v]
    if os.environ.get("DBUS_SESSION_BUS_ADDRESS"):
        mode = output("gsettings", "get", "org.gnome.system.proxy", "mode").strip("'")
        if mode in ("manual", "auto"):
            variables.append("GNOME " + mode)
    print("Прокси  " + (", ".join(variables) or "в окружении не обнаружен"))
    links = output("ip", "-brief", "link", "show", "up")
    vpn = [s.split()[0].split("@")[0] for s in links.splitlines()
           if re.match(r"^(tun|tap|wg|warp|tailscale|proton|ppp|zt|vpn|mullvad)", s, re.I)]
    if vpn:
        print("[?] Возможные VPN-интерфейсы  " + ", ".join(vpn))
    processes = output("ps", "-eo", "comm=").splitlines()
    conflicts = sorted({p.strip() for p in processes if re.match(r"^(adguard|nfqws$|tpws$|goodbyedpi|winws|openvpn|happ|sing-box|xray)", p.strip(), re.I)})
    if processes.count("nfqws2") > (1 if e.queue_owner() else 0):
        conflicts.append("другой nfqws2")
    if conflicts:
        print("[?] Проверьте совместимость сетевых приложений  " + ", ".join(conflicts))
    dns = output("resolvectl", "status")
    if "+DNSOverTLS" in dns:
        print("DNS  systemd-resolved сообщает о DNS over TLS хотя бы на одном интерфейсе.")
    else:
        print("DNS  шифрование не подтверждено. Проверьте настройки браузера и резолвера.")
    for row in Path("/etc/hosts").read_text(errors="replace").splitlines():
        if any(re.search(r"(^|\.)(youtube\.com|youtu\.be|googlevideo\.com|discord\.com|discord\.gg)\.?$", x, re.I)
               for x in row.split("#")[0].split()[1:]):
            print("[?] В /etc/hosts найдены записи Discord или YouTube.")
            break
    e.preflight(cfg)
    print("[OK] Проверены файлы и параметры стратегии " + cfg["profile"])


def cache():
    if os.geteuid() == 0:
        raise ValueError("Запустите zapret-dy cache как обычный пользователь, без sudo.")
    home = Path.home().resolve(strict=True)
    config = Path(os.environ.get("XDG_CONFIG_HOME") or home / ".config")
    candidates = []
    for branch in ("", "PTB", "Canary", "Development"):
        name = "discord" + branch.lower()
        for folder in (config, home / ".var/app" / ("com.discordapp.Discord" + branch) / "config"):
            profile = folder / name
            for label in ("Cache", "Code Cache", "GPUCache"):
                target = profile / label
                if (target.is_dir() and target.is_relative_to(home) and target.resolve() == target
                        and target.stat().st_uid == os.geteuid() and not target.is_mount()):
                    candidates.append(target)
    if not candidates:
        print("Папок кэша Discord в домашнем каталоге не найдено.")
        return
    print("\n".join(str(p) for p in candidates))
    if not sys.stdin.isatty() or input("Удалить только эти каталоги? [д/Н] ").strip().lower() not in ("да", "д", "y", "yes"):
        print("Очистка отменена.")
        return
    names = output("ps", "-u", str(os.geteuid()), "-o", "comm=")
    if not names or re.search(r"^\s*discord", names, re.I | re.M):
        raise RuntimeError("Закройте Discord, включая значок в трее, и повторите команду.")
    for path in candidates:
        if path.resolve(strict=True) != path:
            raise RuntimeError("Путь к кэшу изменился. Операция остановлена.")
        shutil.rmtree(path)
        print(f"[OK] Удалён {path}")


def targets():
    items = []
    for row in (e.ETC / "targets.txt").read_text(encoding="utf-8").splitlines():
        if not row.strip() or row.lstrip().startswith("#"):
            continue
        m = re.fullmatch(r'\s*(\w+)\s*=\s*"([^"]+)"\s*', row)
        if not m:
            raise ValueError("Ожидается запись Имя = \"https://домен\" или Имя = \"PING:IP\".")
        label, target = m.groups()
        if target.startswith("PING:"):
            host, url = str(ipaddress.ip_address(target[5:])), None
        else:
            url = target
            host = urlsplit(url).hostname
            if not host or not re.fullmatch(r"[A-Za-z0-9.-]+", host) or not re.fullmatch(r"https://[A-Za-z0-9.-]+(?:/[^ \t]*)?", url):
                raise ValueError(f"Некорректный адрес для {label}.")
        items.append((label, host, url))
    if not any(url for _, _, url in items):
        raise ValueError("В targets.txt нет HTTPS-адресов.")
    return items


def test(items, extended=False):
    variants = [("HTTP/1.1", ["--http1.1"]), ("TLS1.2", ["--tlsv1.2", "--tls-max", "1.2"]),
                ("TLS1.3", ["--tlsv1.3", "--tls-max", "1.3"])]
    def probe(item):
        name, host, url = item
        hits = 0
        messages = []
        if url:
            for protocol, flags in variants:
                cmd = CURL + ["--noproxy", "*", "--proto", "=https", "--max-time", "7",
                              "-o", "/dev/null", "-w", "%{http_code} %{size_download}"]
                cmd += ["--range", "0-65535", "--max-filesize", "1048576"] if extended else ["--head"]
                res = sp.run(cmd + flags + [url], cwd="/", capture_output=True, timeout=10, **DROP)
                parts = res.stdout.split()
                code, size = map(int, parts) if len(parts) == 2 and all(x.isdigit() for x in parts) else (0, 0)
                if res.returncode == 0 and 100 <= code < 600:
                    hits += 1
                    msg = str(code)
                else:
                    msg = f"curl-{res.returncode}"
                if extended:
                    msg += f"/{size}Б"
                    if res.returncode and 16*1024 <= size <= 20*1024:
                        msg += " (обрыв на 16–20 КиБ)"
                messages.append(f"{protocol} {msg}")
        try:
            ping = sp.run(["/usr/bin/ping", "-n", "-c", "1", "-W", "2", "-w", "3", host],
                          stdout=sp.DEVNULL, stderr=sp.DEVNULL, cwd="/", timeout=8, **DROP)
            messages.append("ping OK" if not ping.returncode else "нет ping")
        except (OSError, sp.TimeoutExpired):
            messages.append("нет ping")
        return hits, f"{name:23}" + "   ".join(messages)
    score, lines = 0, []
    with ThreadPoolExecutor(max_workers=4) as pool:
        for hits, line in pool.map(probe, items):
            print(line)
            lines.append(line)
            score += hits
    line = f"Ответов HTTPS  {score} из {3 * sum(bool(url) for _, _, url in items)}. Ping в результат не входит."
    print(line)
    return score, lines + [line]


def save(lines):
    with tempfile.NamedTemporaryFile(mode="w", prefix="zapret-dy-", suffix=".txt", dir="/var/tmp",
                                     encoding="utf-8", delete=False) as report:
        report.write(datetime.now().isoformat(timespec="seconds") + "\n" + "\n".join(lines) + "\n")
        if os.geteuid() == 0 and os.environ.get("SUDO_UID", "").isdigit():
            os.fchown(report.fileno(), int(os.environ["SUDO_UID"]), -1)
    print(f"Отчёт  {report.name}")
