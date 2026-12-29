"""Локальный запуск профилей Flowseal 2.0.0 на Debian 13."""
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import socket
import subprocess as sp
import tempfile
import time
import iptables_backend as ipt

BASE = Path(__file__).resolve().parent
ETC = Path("/etc/zapret-dy")
CONFIG = ETC / "settings.json"
IPSET = ETC / "lists/ipset-all.txt"
CAT = json.loads((BASE / "catalog.json").read_text(encoding="utf-8"))
PROFILES = CAT["profiles"]
ENGINE = BASE / "nfqws2"
TABLE = "zapret_dy"
QUEUE = 20472
MARK = "0x40000000"
NFT = "/usr/sbin/nft"
UNIT = "zapret-dy.service"
OWNER = "managed by zapret-dy v2 queue 20472"
STATE = Path("/run/zapret-dy.firewall")
OPTIONS = {
    "firewall": ("auto", "iptables", "nftables"),
    "profile": PROFILES, "game": ("disabled", "tcp", "udp", "all"),
    "youtube": ("disabled", *CAT["youtube"]), "ipset": ("loaded", "none", "any"),
    "updates": ("on", "off"),
    "discord": ("ACTIVE_DISCORD", *[k for k in CAT["blobs"] if not k.startswith("ACTIVE_")]),
    "gamesample": ("ACTIVE_GAME", *[k for k in CAT["blobs"] if not k.startswith("ACTIVE_")]),
}


def ports(text):
    """Проверить порты и объединить пересекающиеся диапазоны."""
    spans = []
    if not isinstance(text, str) or not text or len(text) > 2048:
        raise ValueError("Укажите порты, например 1024-1934,1936-65535")
    for item in text.split(","):
        if not re.fullmatch(r"[1-9][0-9]{0,4}(-[1-9][0-9]{0,4})?", item):
            raise ValueError(f"Недопустимый порт или диапазон {item!r}")
        lo, hi = int(item.split("-")[0]), int(item.split("-")[-1])
        if not lo <= hi <= 65535:
            raise ValueError(f"Диапазон вне 1–65535 или записан в обратном порядке. Получено {item!r}")
        spans.append((lo, hi))
    result = []
    for lo, hi in sorted(spans):
        if result and lo <= result[-1][1] + 1:
            result[-1] = (result[-1][0], max(result[-1][1], hi))
        else:
            result.append((lo, hi))
    return ",".join(f"{a}-{b}" if a != b else str(a) for a, b in result)


def validate(cfg):
    # В конфигурации 2.0.0-1 этого поля нет. Файл остаётся прежним до смены настройки.
    if isinstance(cfg, dict):
        cfg.setdefault("firewall", "auto")
    if not isinstance(cfg, dict) or set(cfg) != set(OPTIONS) | {"tcp", "udp"}:
        raise ValueError(f"Проверьте набор полей в {CONFIG}")
    for key, allowed in OPTIONS.items():
        if not isinstance(cfg[key], str) or cfg[key] not in allowed:
            raise ValueError(f"{key} — выберите одно из значений {', '.join(allowed)}")
    for proto in ("tcp", "udp"):
        cfg[proto] = ports(cfg[proto])
    return cfg


def read_config():
    return validate(json.loads(CONFIG.read_text(encoding="utf-8")))


def atomic(path, data):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        temp = Path(f.name)
        try:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
            temp.chmod(0o644)
            temp.replace(path)
        finally:
            temp.unlink(missing_ok=True)


@contextlib.contextmanager
def lock(name):
    with open(f"/run/zapret-dy-{name}.lock", "a", encoding="ascii") as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise RuntimeError("Уже выполняется другая операция zapret-dy.") from None
        yield


def enabled(cfg, proto):
    return cfg["game"] in ("all", proto) and cfg["ipset"] != "none"


def arguments(cfg, *, check=False):
    validate(cfg)
    args = [str(ENGINE), f"--qnum={QUEUE}", f"--fwmark={MARK}"]
    if check:
        args += ["--dry-run"]
    if os.geteuid() == 0:
        args += ["--uid=65534:65534"]
    ws = CAT["youtube"].get(cfg["youtube"])
    if ws:
        args.extend(CAT["ws_options"] + ws["options"])

    lines = (BASE / "profiles" / (cfg["profile"] + ".args")).read_text(encoding="utf-8").splitlines()
    # Разделитель --new относится к профилям, а не к отдельным строкам.
    blocks = []
    for part in "\n".join(lines).split("\n--new\n"):
        block = part.splitlines()
        if block[0] == "{youtube}":
            if ws:
                blocks.append(CAT["ws_profile"] + ws["actions"])
            block = block[1:]
        if not block:
            continue
        if block[0] in ("--name=GameFilter TCP", "--name=GameFilter UDP"):
            if not enabled(cfg, block[0][-3:].lower()):
                continue
        selector = "--ipset={lists}/ipset-all.txt"
        if selector in block:
            if cfg["ipset"] == "none":
                continue
            if cfg["ipset"] == "any":
                block.remove(selector)
            elif not IPSET.is_file() or not IPSET.stat().st_size:
                raise ValueError(f"Нет списка сетей {IPSET}. Обновите его или измените режим IPSet.")
        blocks.append(block)
    for i, block in enumerate(blocks):
        if i:
            args.append("--new")
        for arg in block:
            if arg == "--ipcache-hostname=1" and arg in args:
                continue
            args.append(arg.replace("{lists}", str(ETC / "lists")).replace("{tcp}", cfg["tcp"]).replace("{udp}", cfg["udp"]))
            if arg == "--lua-init=@lua/blobs.lua":
                for var, key in [("ACTIVE_DISCORD", "discord"), ("ACTIVE_GAME", "gamesample")]:
                    if cfg[key] != var:
                        args.append(f"--lua-init={var}={cfg[key]}")
    return args


def chosen(cfg, proto):
    return ports(CAT[proto] + ("," + cfg[proto] if enabled(cfg, proto) else ""))


def rules(cfg):
    tcp, udp = chosen(cfg, "tcp"), chosen(cfg, "udp")
    # Только локальные подключения. Новые пакеты самого nfqws2 в очередь не возвращаются.
    def exclude(direction):
        addr = "daddr" if direction == "out" else "saddr"
        return f"""meta mark & {MARK} != 0 return
        ip {addr} {{ 0.0.0.0/8, 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4, 255.255.255.255 }} return
        ip6 {addr} {{ ::1, 2001::/32, fc00::/7, fe80::/10, ff00::/8 }} return"""
    return f"""create table inet {TABLE} {{ comment "{OWNER}"; }}
add chain inet {TABLE} local_out {{ type filter hook output priority -150; policy accept; }}
add chain inet {TABLE} local_in {{ type filter hook input priority -10; policy accept; }}
""" + "".join(f"add rule inet {TABLE} {chain} {rule.strip()}\n"
              for chain, lines in [
                  ("local_out", f"""oifname "lo" return
                    {exclude('out')}
                    ct direction original tcp dport {{ {tcp} }} counter queue num {QUEUE} bypass
                    ct direction original udp dport {{ {udp} }} counter queue num {QUEUE} bypass"""),
                  ("local_in", f"""iifname "lo" return
                    {exclude('in')}
                    ct direction reply tcp sport {{ {tcp} }} tcp flags & (syn | rst | fin) != 0 counter queue num {QUEUE} bypass""")
              ] for rule in lines.splitlines())


def preflight(cfg):
    for name in CAT["blobs"].values():
        if not (BASE / "bin" / name).stat().st_size:
            raise ValueError(f"Пустой файл bin/{name}")
    result = sp.run(arguments(cfg, check=True), cwd=BASE, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=30)
    if result.returncode:
        raise RuntimeError(result.stdout.decode(errors="replace").strip())


def nft_cleanup():
    r = sp.run([NFT, "list", "table", "inet", TABLE], capture_output=True)
    if r.returncode:
        return
    if f'comment "{OWNER}"'.encode() not in r.stdout:
        raise RuntimeError(f"Таблица {TABLE} занята другой программой, она оставлена без изменений.")
    sp.run([NFT, "delete", "table", "inet", TABLE], check=True)


def backends(cfg):
    mode = cfg["firewall"]
    if mode == "iptables" or (mode == "auto" and Path("/usr/sbin/iptables").is_file()):
        return ipt.selected()
    if not Path(NFT).is_file():
        raise RuntimeError("Не найден nft. Установите nftables или выберите iptables.")
    return ["nftables"]


def load_modules(cfg):
    # У основной службы нет CAP_SYS_MODULE. Для legacy заранее загружаем
    # только необходимые компоненты ядра. Встроенные могут не иметь файла .ko.
    modules = {"iptables-legacy": "iptable_mangle", "ip6tables-legacy": "ip6table_mangle"}
    needed = ["nfnetlink_queue"]
    for backend in backends(cfg):
        if backend in modules:
            needed.append(modules[backend])
    if len(needed) > 1:
        needed.extend(("xt_NFQUEUE", "xt_conntrack", "xt_multiport", "xt_mark", "xt_comment"))
    for name in needed:
        if not (Path("/sys/module") / name).is_dir():
            sp.run(["/usr/sbin/modprobe", "-q", name], check=False, timeout=8)


def cleanup():
    if not STATE.exists():
        return
    names = STATE.read_text(encoding="ascii").split()
    errors = []
    for name in names:
        try:
            if name == "nftables":
                nft_cleanup()
            else:
                ipt.remove(name)
        except (OSError, ValueError, RuntimeError, sp.SubprocessError) as err:
            errors.append(str(err))
    if errors:
        raise RuntimeError("Ошибка удаления правил. " + " / ".join(errors))
    STATE.unlink(missing_ok=True)


def prepare(cfg):
    plans = {}
    for name in backends(cfg):
        if name == "nftables":
            nft_cleanup()
            data = rules(cfg).encode()
            sp.run([NFT, "--check", "-f", "-"], input=data, check=True)
        else:
            ipt.remove(name, starting=True)
            data = ipt.rules(name, chosen(cfg, "tcp"), chosen(cfg, "udp"), MARK, QUEUE)
            ipt.restore(name, data, test=True)
        plans[name] = data
    return plans


def install_rules(plans):
    # Запоминаем конкретные программы и до установки IPv4, и до установки IPv6.
    # Остановка работает и после смены настроек или системных alternatives.
    atomic(STATE, (" ".join(plans) + "\n").encode())
    for name, data in plans.items():
        if name == "nftables":
            sp.run([NFT, "-f", "-"], input=data, check=True)
        else:
            ipt.restore(name, data)


def queue_info():
    try:
        for line in Path("/proc/net/netfilter/nfnetlink_queue").read_text().splitlines():
            fields = line.split()
            if len(fields) >= 2 and int(fields[0]) == QUEUE:
                return int(fields[1]), int(fields[7]) if len(fields) >= 8 else None
    except FileNotFoundError:
        pass
    return None, None


def queue_owner():
    return queue_info()[0]


@contextlib.contextmanager
def running(cfg, quiet=False):
    with lock("engine"):
        if queue_owner() is not None:
            raise RuntimeError(f"Очередь NFQUEUE {QUEUE} уже занята.")
        preflight(cfg)
        cleanup()
        plans = prepare(cfg)
        with sp.Popen(arguments(cfg), cwd=BASE, stdout=sp.DEVNULL if quiet else None) as proc:
            try:
                for _ in range(300):
                    if proc.poll() is not None:
                        raise RuntimeError(f"nfqws2 завершился при запуске (код {proc.returncode}).")
                    if queue_owner() == proc.pid:
                        break
                    time.sleep(.05)
                else:
                    raise RuntimeError("Нет готовой очереди nfqws2. Проверьте nfnetlink_queue и /proc/net/netfilter.")
                install_rules(plans)
                yield proc
            finally:
                try:
                    cleanup()
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(4)
                        except sp.TimeoutExpired:
                            proc.kill()


def serve(cfg):
    stopped = False

    def stop(*_):
        nonlocal stopped
        stopped = True

    signal.signal(signal.SIGTERM, stop)
    with running(cfg) as proc:
        address = os.environ.get("NOTIFY_SOCKET")
        if address:
            with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
                sock.connect("\0" + address[1:] if address.startswith("@") else address)
                names = STATE.read_text(encoding="ascii").strip()
                sock.sendall(f"READY=1\nSTATUS={PROFILES[cfg['profile']]} / {names} / NFQUEUE {QUEUE}".encode())
        # Не блокируем обработку SIGTERM в waitpid до завершения дочернего процесса.
        while not stopped:
            if proc.poll() is not None:
                raise RuntimeError(f"Процесс nfqws2 неожиданно завершился (код {proc.returncode}).")
            time.sleep(.2)
