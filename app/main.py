#!/usr/bin/python3
"""Команды для установленного пакета zapret-dy."""
import json
import os
from pathlib import Path
import signal
import subprocess as sp
import sys

# -I исключает текущий каталог и пользовательский PYTHONPATH.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import engine as e

os.environ["PATH"] = "/usr/sbin:/usr/bin:/sbin:/bin"
sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
sys.stderr.reconfigure(encoding="utf-8")
HELP = """zapret-dy                       Открыть меню
zapret-dy profiles              Перечень стратегий
zapret-dy show                  Текущие настройки
zapret-dy check [профиль|all]   Проверка параметров без запуска
zapret-dy start [профиль]       Запуск или смена стратегии
zapret-dy stop | restart        Остановка или перезапуск
zapret-dy enable | disable      Включить или убрать автозапуск
zapret-dy status | log          Состояние или журнал systemd
zapret-dy set КЛЮЧ ЗНАЧЕНИЕ     Сохранить настройку
zapret-dy options КЛЮЧ          Допустимые значения
zapret-dy diagnose              Диагностика Linux
zapret-dy timestamps            Включить TCP timestamps до перезагрузки
zapret-dy cache                 Очистка кэша Discord с подтверждением
zapret-dy update-ipset          Обновить список сетей
zapret-dy restore-ipset         Вернуть список из резервной копии
zapret-dy hosts | version       Сверить hosts или версию Flowseal
zapret-dy test [--data]         Проверить доступность из текущей сети
zapret-dy compare [--data] alt11 alt general    Сравнить профили
zapret-dy compare all           Последовательно проверить все стратегии

Ключи настроек — profile, game, tcp, udp, ipset, youtube, updates, discord, gamesample, firewall.
Для firewall доступны auto, iptables и nftables. В auto приоритет у системного iptables.
Укажите номер из списка или короткое имя стратегии. Например, zapret-dy start alt11.
Команда enable включает автозапуск. Для немедленного запуска используйте start."""


def ctl(*args, check=True):
    return sp.run(["/usr/bin/systemctl", *args, e.UNIT], check=check).returncode == 0


def active():
    return ctl("is-active", "--quiet", check=False)


def profile(text):
    text = text.lower()
    if text in e.PROFILES:
        return text
    if text.isdecimal() and 1 <= int(text) <= len(e.PROFILES):
        return list(e.PROFILES)[int(text) - 1]
    raise ValueError(f"Нет профиля {text!r}. См. zapret-dy profiles.")


def select(values, arg):
    if arg in values:
        return arg
    if arg.isdecimal() and 1 <= int(arg) <= len(values):
        return list(values)[int(arg)-1]
    raise ValueError("Недопустимый вариант.")


def replace_file(path, data, cfg, start=False, refresh=True):
    old = path.read_bytes()
    was_active = active() if refresh else False
    try:
        e.atomic(path, data)
        e.preflight(cfg)
        if was_active or start:
            ctl("restart")
    except (Exception, KeyboardInterrupt):
        e.atomic(path, old)
        print("Возвращена предыдущая версия файла.", file=sys.stderr)
        if was_active:
            ctl("restart", check=False)
        elif start:
            ctl("stop", check=False)
        raise


def change(cfg, key, value, start=False):
    if key in e.OPTIONS:
        value = select(e.OPTIONS[key], value)
    elif key not in ("tcp", "udp"):
        raise ValueError(f"Нет параметра {key!r}.")
    updated = e.validate({**cfg, key: value})
    if key == "firewall":
        e.backends(updated)
    data = (json.dumps(updated, indent=2) + "\n").encode()
    replace_file(e.CONFIG, data, updated, start, key != "updates")
    print(f"Сохранено  {key} = {updated[key]}")


def show(cfg):
    print(f"Стратегия  {e.PROFILES[cfg['profile']]}    YouTube WS  {cfg['youtube']}    IPSet  {cfg['ipset']}")
    print(f"Брандмауэр  {cfg['firewall']}" + (f"    Активные правила  {e.STATE.read_text().strip()}" if e.STATE.is_file() else ""))
    print(f"Игры  {cfg['game']}    TCP  {cfg['tcp']}    UDP  {cfg['udp']}")
    print(f"Discord UDP  {cfg['discord']}    Игры UDP  {cfg['gamesample']}    Проверка версий  {cfg['updates']}")
    if cfg["ipset"] == "none" and cfg["game"] != "disabled":
        print("Режим IPSet none отключает и игровые профили.")


def compare(cfg, args):
    import checks
    extended = "--data" in args
    keys = [v for v in args if v != "--data"]
    if not keys:
        raise ValueError("Укажите несколько профилей через пробел или all.")
    targets = checks.targets()
    keys = list(e.PROFILES) if keys == ["all"] else list(dict.fromkeys(map(profile, keys)))
    e.load_modules(cfg)
    previous = active()
    results = {}
    report = ["Обработка трафика  " + ", ".join(e.backends(cfg))]
    print(report[0])
    interrupted = signal.getsignal(signal.SIGTERM)
    def cancel(*_):
        raise KeyboardInterrupt
    signal.signal(signal.SIGTERM, cancel)
    try:
        if previous:
            ctl("stop")
        for key in keys:
            print(f"\n{e.PROFILES[key]}")
            report.append(e.PROFILES[key])
            with e.running({**cfg, "profile": key}, quiet=True) as proc:
                _, first = e.queue_info()
                score, lines = checks.test(targets, extended)
                owner, last = e.queue_info()
                if proc.poll() is not None or owner != proc.pid:
                    raise RuntimeError(f"Во время теста завершился nfqws2 ({key}).")
                report.extend(lines)
                if first is not None and last is not None:
                    packets = (last - first) % (1 << 32)
                    msg = f"Пакетов в NFQUEUE за время теста  {packets}"
                    if not packets:
                        msg += ". Трафик не попал в очередь, профиль исключён из сравнения."
                    print(msg)
                    report.append(msg)
                    if not packets:
                        continue
                results[key] = score
    finally:
        signal.signal(signal.SIGTERM, interrupted)
        if previous:
            ctl("start")
            print("Прежняя служба снова запущена.")
    if results:
        ranking = sorted(results, key=results.get, reverse=True)
        summary = "Успешные соединения  " + ", ".join(f"{key} = {results[key]}" for key in ranking)
        print(summary)
        report.append(summary)
        if results[ranking[0]]:
            verdict = "Лидируют  " + ", ".join(k for k in ranking if results[k] == results[ranking[0]])
        else:
            verdict = "Ни одно соединение не удалось. Проверьте сеть и DNS."
    else:
        verdict = "Нет трафика в NFQUEUE. Проверьте сеть, DNS и правила брандмауэра."
    print(verdict)
    report.append(verdict)
    checks.save(report)


def main(cmd, args):
    if cmd in ("help", "-h", "--help"):
        print(HELP)
        return
    if cmd == "_cleanup":
        if os.geteuid():
            raise RuntimeError("Нужны права администратора.")
        with e.lock("engine"):
            e.cleanup()
        return
    if cmd in ("stop", "disable", "enable"):
        ctl(cmd)
        return
    if cmd == "log":
        sp.run(["journalctl", "--no-pager", "-u", e.UNIT, "-n", "75"], check=True)
        return
    if cmd == "timestamps":
        if Path("/proc/sys/net/ipv4/tcp_timestamps").read_text().strip() == "0":
            sp.run(["/usr/sbin/sysctl", "-w", "net.ipv4.tcp_timestamps=1"], check=True)
        else:
            print("TCP timestamps уже включены.")
        return
    if cmd == "profiles":
        for i, (k, name) in enumerate(e.PROFILES.items(), 1):
            print(f"{i:2}. {name:<30} {k}")
        return
    if cmd == "options" and len(args) == 1 and args[0] in e.OPTIONS:
        for i, k in enumerate(e.OPTIONS[args[0]], 1):
            print(f"{i:2}. {k}  {e.CAT['blobs'].get(k, '')}")
        return
    cfg = e.read_config()
    if cmd == "_modules":
        if os.geteuid():
            raise RuntimeError("Нужны права администратора.")
        e.load_modules(cfg)
    elif cmd == "_serve":
        e.serve(cfg)
    elif cmd == "show":
        show(cfg)
    elif cmd == "get" and len(args) == 1 and args[0] in cfg:
        print(cfg[args[0]])
    elif cmd == "status":
        show(cfg)
        ctl("--no-pager", "status", check=False)
    elif cmd == "set" and len(args) == 2:
        change(cfg, *args)
    elif cmd == "start" and len(args) == 1:
        change(cfg, "profile", profile(args[0]), start=True)
        print("Служба запущена.")
    elif cmd in ("start", "restart") and not args:
        e.preflight(cfg)
        ctl(cmd)
        print("Служба запущена.")
    elif cmd == "check" and len(args) <= 1:
        keys = e.PROFILES if args == ["all"] else [profile(args[0]) if args else cfg["profile"]]
        for k in keys:
            e.preflight({**cfg, "profile": k})
            print(f"[OK] {e.PROFILES[k]}")
    elif cmd == "compare":
        compare(cfg, args)
    elif cmd in ("hosts", "version", "auto", "diagnose", "cache", "update-ipset", "restore-ipset", "test"):
        import checks
        if cmd == "diagnose":
            checks.diagnose(cfg)
        elif cmd == "cache":
            checks.cache()
        elif cmd == "test" and args in ([], ["--data"]):
            checks.test(checks.targets(), bool(args))
        elif cmd in ("update-ipset", "restore-ipset"):
            data = checks.ipset(cmd == "restore-ipset")
            replace_file(e.IPSET, data, cfg)
            print(f"Обновлён список {e.IPSET}. Выбранный режим IPSet сохранён.")
        elif cmd == "hosts":
            checks.hosts()
        elif cmd in ("version", "auto"):
            if cmd == "version" or cfg["updates"] == "on":
                checks.version(cmd == "auto")
        else:
            raise ValueError(HELP)
    else:
        raise ValueError(HELP)


if __name__ == "__main__":
    cmd, *args = sys.argv[1:] or ["help"]
    try:
        if cmd in ("start", "stop", "restart", "set", "compare", "update-ipset", "restore-ipset", "enable", "disable", "timestamps"):
            if os.geteuid():
                raise RuntimeError("Нужны права администратора.")
            with e.lock("control"):
                main(cmd, args)
        else:
            main(cmd, args)
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, ValueError, RuntimeError, sp.SubprocessError) as err:
        print(f"Ошибка. {err}", file=sys.stderr)
        if cmd in ("start", "restart", "set"):
            print("Журнал службы доступен по команде zapret-dy log.", file=sys.stderr)
        sys.exit(1)
