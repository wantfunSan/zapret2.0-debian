#!/bin/bash
# Меню и консольные команды zapret-dy для Debian 13.
set -u
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
export LC_ALL=C.UTF-8
app=/usr/lib/zapret-dy/main.py

run() {
    local -a prefix=()
    case "$1" in
        start|stop|restart|enable|disable|set|timestamps|update-ipset|restore-ipset|compare)
            if ((EUID != 0)); then
                if ! command -v sudo >/dev/null; then
                    echo 'Для управления службой выполните su - и запустите zapret-dy от root.' >&2
                    return 1
                fi
                prefix=(sudo --)
            fi
            ;;
    esac
    "${prefix[@]}" /usr/bin/python3 -I -B "$app" "$@"
}

if [[ ${1:-menu} != menu ]]; then
    run "$@"
    exit $?
fi

choose() {
    local key=$1 answer
    run options "$key" || return
    read -r -p 'Номер или имя, Enter для отмены > ' answer || return
    [[ -z $answer ]] || run set "$key" "$answer"
}

confirm() {
    local reply
    read -r -p "$1 [д/Н] " reply && [[ $reply =~ ^([дДyY]|да|yes)$ ]]
}

compare() {
    local input
    local -a args=()
    run profiles
    echo 'Укажите номера через пробел или all. Для проверки загрузки добавьте --data.'
    echo 'Во время проверки будет временно изменяться обработка трафика компьютера.'
    read -r -p 'Профили, Enter для отмены > ' input || return
    [[ -n $input ]] || return 0
    read -r -a args <<< "$input"
    run compare "${args[@]}"
}

# Автопроверка сообщает о версии Flowseal и не заменяет файлы.
if [[ -t 0 ]]; then
    run auto 2>/dev/null || true
fi
while true; do
    printf '\n\033[1mZapret  /  Discord и YouTube    2.0.0    Debian 13\033[0m\n'
    run show
    state=$(systemctl is-active zapret-dy.service 2>/dev/null)
    boot=$(systemctl is-enabled zapret-dy.service 2>/dev/null)
    printf 'Служба  %s    Автозапуск  %s\n\n' "${state:-?}" "${boot:-?}"
    cat <<'MENU'
   1  Выбрать стратегию и запустить       10  Сверить hosts
   2  Остановить                          11  Проверить версию Flowseal
   3  Состояние службы                    12  Диагностика
   4  Игровой фильтр и порты              13  Тесты и сравнение стратегий
   5  Режим IPSet                         14  Автозапуск при загрузке
   6  Проверка версии при открытии        15  Перезапустить
   7  YouTube WS                          16  Журнал службы
   8  Образцы UDP для Discord и игр       17  Очистить кэш Discord
   9  Обновить или вернуть IPSet          18  Брандмауэр
   0  Выход
MENU
    read -r -p 'Действие > ' action || break
    case "$action" in
        0|q|Q) break ;;
        1)
            run profiles
            read -r -p 'Номер или имя, Enter для отмены > ' answer || break
            [[ -z $answer ]] || run start "$answer"
            ;;
        2) run stop ;;
        3) run status ;;
        4)
            read -r -p '1 — режим, 2 — порты TCP, 3 — порты UDP > ' mode || break
            case "$mode" in
                1) choose game ;;
                2|3)
                    proto=tcp
                    [[ $mode == 3 ]] && proto=udp
                    read -r -p 'Порты, например 1024-1934,1936-65535 > ' answer || break
                    [[ -z $answer ]] || run set "$proto" "${answer// /}"
                    ;;
            esac ;;
        5)
            echo 'loaded — по списку, none — без IP-профилей и игр, any — все внешние адреса.'
            choose ipset ;;
        6) choose updates ;;
        7) choose youtube ;;
        8)
            read -r -p '1 — Discord UDP, 2 — игры UDP > ' mode || break
            case "$mode" in 1) choose discord ;; 2) choose gamesample ;; esac ;;
        9)
            read -r -p '1 — скачать список Flowseal, 2 — восстановить копию > ' mode || break
            case "$mode" in 1) run update-ipset ;; 2) run restore-ipset ;; esac ;;
        10) run hosts ;;
        11) run version ;;
        12)
            run diagnose
            if [[ $(cat /proc/sys/net/ipv4/tcp_timestamps 2>/dev/null) == 0 ]]; then
                if confirm 'Включить TCP timestamps до перезагрузки?'; then run timestamps; fi
            fi ;;
        13)
            read -r -p '1 — HTTP и TLS, 2 — тест загрузки, 3 — сравнить стратегии, 4 — проверка параметров > ' mode || break
            case "$mode" in
                1) run test ;; 2) run test --data ;; 3) compare ;; 4) run check all ;;
            esac ;;
        14)
            if [[ $boot == enabled ]]; then
                if confirm 'Отключить автозапуск?'; then run disable; fi
            else
                if confirm 'Включить автозапуск?'; then run enable; fi
            fi ;;
        15) run restart ;;
        16) run log ;;
        17) run cache ;;
        18) choose firewall ;;
        *) echo 'Выберите пункт от 0 до 18.' ;;
    esac
    read -r -p 'Enter — вернуться в меню ' _ || break
done
