"""Правила для выбранных в Debian вариантов iptables и ip6tables."""
from pathlib import Path
import re
import subprocess as sp

BIN = Path("/usr/sbin")
CHAINS = ("ZDY20472_OUT", "ZDY20472_IN")
TAG = "zapret-dy-20472"
PROGRAMS = tuple(f"{tool}-{kind}" for tool in ("iptables", "ip6tables")
                 for kind in ("legacy", "nft"))
LOCAL4 = ("0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16",
          "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "255.255.255.255/32")
LOCAL6 = ("::1/128", "2001::/32", "fc00::/7", "fe80::/10", "ff00::/8")


def selected():
    names = ["iptables"]
    if Path("/proc/net/if_inet6").exists():
        names.append("ip6tables")
    result = []
    for name in names:
        line = sp.check_output([BIN / name, "--version"], text=True, timeout=5)
        if "(nf_tables)" in line:
            kind = "nft"
        elif "(legacy)" in line:
            kind = "legacy"
        else:
            raise RuntimeError(f"Неизвестный вариант {name}. Проверьте {name} --version.")
        program = f"{name}-{kind}"
        if not (BIN / (program + "-restore")).is_file():
            raise RuntimeError(f"Не найден {program}-restore. Установите пакет iptables.")
        result.append(program)
    return result


def groups(text):
    """В multiport диапазон занимает два из пятнадцати доступных мест."""
    batch, size = [], 0
    for span in text.split(","):
        n = 2 if "-" in span else 1
        if size+n > 15:
            yield ",".join(batch)
            batch, size = [], 0
        batch.append(span.replace("-", ":"))
        size += n
    if batch:
        yield ",".join(batch)


def rules(program, tcp, udp, mark, number):
    external = LOCAL6 if program.startswith("ip6") else LOCAL4
    out, incoming = CHAINS
    annotation = f"-m comment --comment {TAG}"
    commands = [f"-N {out}", f"-N {incoming}"]
    for chain, flag in [(out, "-d"), (incoming, "-s")]:
        for network in external:
            commands.append(f"-A {chain} {flag} {network} {annotation} -j RETURN")
    for chain, proto, spans in ((out, "tcp", tcp), (out, "udp", udp), (incoming, "tcp", tcp)):
        match = "--dports" if chain == out else "--sports"
        flags = "" if chain == out else " -m tcp ! --tcp-flags SYN,RST,FIN NONE"
        for group in groups(spans):
            commands.append(f"-A {chain} -p {proto} -m multiport {match} {group}{flags} "
                            f"{annotation} -j NFQUEUE --queue-num {number} --queue-bypass")
    for hook, dev, direction, chain in [("OUTPUT", "-o", "ORIGINAL", out),
                                         ("INPUT", "-i", "REPLY", incoming)]:
        commands.append(f"-A {hook} ! {dev} lo -m mark ! --mark {mark}/{mark} "
                        f"-m conntrack --ctdir {direction} {annotation} -j {chain}")
    return commands


def restore(program, commands, test=False):
    if program not in PROGRAMS:
        raise ValueError("Недопустимый вариант iptables.")
    args = [BIN / (program + "-restore"), "-w", "5", "--noflush"]
    if test:
        args.append("--test")
    data = "*mangle\n" + "\n".join(commands) + "\nCOMMIT\n"
    sp.run(args, input=data.encode(), check=True, timeout=15)


def remove(program, starting=False):
    """Удалять только помеченные правила. При наличии чужих правил сохранить цепочку."""
    if program not in PROGRAMS:
        raise ValueError("Недопустимый вариант iptables.")
    table = sp.check_output([BIN / program, "-w", "5", "-t", "mangle", "-S"],
                            text=True, errors="replace", timeout=15).splitlines()
    deletes, drop, occupied = [], [], []
    for chain in CHAINS:
        if f"-N {chain}" not in table:
            continue
        relevant = [line for line in table if line.startswith("-A ") and
                    (line.startswith(f"-A {chain} ") or line.endswith((f" -j {chain}", f" -g {chain}")))]
        marked = [line for line in relevant if re.search(rf' -m comment --comment "?{TAG}"? ', line)
                  and line.split()[1] in (chain, "OUTPUT", "INPUT")]
        deletes.extend("-D " + line[3:] for line in marked)
        if marked and len(marked) == len(relevant):
            drop.append(f"-X {chain}")
        else:
            occupied.append(chain)
    if deletes:
        restore(program, deletes + drop)
    if starting and occupied:
        raise RuntimeError(f"{program} — имя цепочки занято другой программой ({', '.join(occupied)}).")
