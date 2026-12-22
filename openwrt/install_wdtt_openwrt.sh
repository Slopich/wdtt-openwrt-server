#!/bin/sh
# ============================================================
#  WDTT server v2 — установщик для OpenWrt 24.10+ (aarch64)
#  (Routerich AX3000 / MT7981BA и другие aarch64-роутеры)
#
#  Что делает:
#   - скачивает бинарник wdtt-server v2 (статический ELF aarch64)
#   - ставит его в /usr/bin/wdtt-server
#   - создаёт конфиг /etc/wdtt/wdtt.env и пустую базу passwords.json
#   - настраивает firewall (fw4/nftables): зона wdtt (wdtt0+wdttraw0),
#     NAT (masq), форвардинг wdtt->wan и wdtt->lan,
#     входное правило UDP 56000-56003 из зоны wan
#   - кладёт MSS-clamp 1200 в /etc/nftables.d/99-wdtt-mss.nft
#     (иначе крупные TCP-сегменты попадают в чёрную дыру туннеля)
#   - включает ip_forward, создаёт procd-службу /etc/init.d/wdtt
#
#  Использование:
#    sh install_wdtt_openwrt_v2.sh [пароль_туннеля] [опции]
#
#  Опции:
#    --dtls-port N      UDP DTLS-порт (по умолчанию 56000)
#    --wg-port N        внутренний UDP порт WireGuard (по умолчанию 56001)
#    --direct-port N    порт клиентов без DTLS (по умолчанию 56002)
#    --raw-port N       порт raw-IP клиентов (по умолчанию 56003)
#    --dns SERVERS      DNS для клиентов (по умолчанию 8.8.8.8)
#    --binary PATH      взять бинарник из локального файла (без скачивания)
#    --sha256 HASH      ожидаемая SHA256 бинарника (по умолчанию вшита ниже)
#    --no-verify        не проверять контрольную сумму
#    --nat-iface NAME   жёстко указать NAT-интерфейс (обычно не нужно)
#    --yes              не задавать вопросов (пароль генерируется сам)
#    --http-user LOGIN  логин для ресурса с паролем (nginx auth_basic)
#    --http-pass PASS   пароль (удобнее задавать через переменную окружения
#                       WDTT_HTTP_PASS, чтобы он не светился в ps/истории)
#
#  Действия:
#    sh install_wdtt_openwrt_v2.sh status
#    sh install_wdtt_openwrt_v2.sh uninstall
# ============================================================

set -u

SCRIPT_VERSION="2.0"
APP_NAME="wdtt-server"

# ============================================================
#  >>> ССЫЛКА ДЛЯ СКАЧИВАНИЯ СЕРВЕРА WDTT v2 <<<
#
#  Вставьте сюда ссылки на СВОЙ ресурс, откуда роутер будет
#  скачивать бинарник. Какие файлы нужно разложить на вашем ресурсе (положите их рядом
#  друг с другом):
#
#    1) wdtt-server-v2-aarch64   — бинарник сервера v2
#       (статический ELF aarch64, ~9.2 МБ)
#       Оригинал: Workspace/wdtt-openwrt/wdtt-server-v2-aarch64
#       SHA256:   a20e28cf358bad89ef4c91e0f1bb86b9d8b9386481684873667ad74188db400b
#
#    2) SHA256SUMS-v2.txt        — файл контрольных сумм (НЕОБЯЗАТЕЛЬНО,
#       если не положите — сверим с хешем, вшитым в этот скрипт)
#       Оригинал: Workspace/wdtt-openwrt/SHA256SUMS-v2.txt
#
#  Пример структуры на вашем сервере:
#    https://ваш-ресурс/wdtt/wdtt-server-v2-aarch64
#    https://ваш-ресурс/wdtt/SHA256SUMS-v2.txt
# ============================================================
BINARY_URL="https://old.zeppcorp.ru/wdtt-server-v2-aarch64"
SUMS_URL="https://old.zeppcorp.ru/SHA256SUMS-v2.txt"   # можно оставить пустой, если файла сумм нет
#
#  Если ресурс защищён паролем (nginx auth_basic / HTTP Basic Auth) —
#  укажите логин и пароль одним из способов:
#    1) опции скрипта:  --http-user ЛОГИН --http-pass ПАРОЛЬ
#    2) переменные окружения:  WDTT_HTTP_USER=ЛОГИН WDTT_HTTP_PASS=ПАРОЛЬ sh ...
HTTP_USER="${WDTT_HTTP_USER:-}"
HTTP_PASS="${WDTT_HTTP_PASS:-}"

# Вшитая контрольная сумма оригинального бинарника v2
EXPECTED_SHA256="a20e28cf358bad89ef4c91e0f1bb86b9d8b9386481684873667ad74188db400b"

BIN_PATH="/usr/bin/wdtt-server"
CONF_DIR="/etc/wdtt"
ENV_FILE="/etc/wdtt/wdtt.env"
INIT_SCRIPT="/etc/init.d/wdtt"
MSS_FILE="/etc/nftables.d/99-wdtt-mss.nft"
IFACE="wdtt0"
IFACE_RAW="wdttraw0"
SUBNET="10.66.66.0/24"

DTLS_PORT="56000"
WG_PORT="56001"
DIRECT_PORT="56002"
RAW_PORT="56003"
DNS_SERVERS="8.8.8.8"
NAT_IFACE=""
LOCAL_BIN=""
PASSWORD=""
AUTO_YES=0
NO_VERIFY=0

say()  { printf '%s\n' "$*"; }
warn() { printf '[!] %s\n' "$*"; }
die()  { printf '[x] %s\n' "$*" >&2; exit 1; }

# ---------- аргументы ----------
action="install"
case "${1:-}" in
    status|uninstall|install) action="$1"; shift ;;
esac

while [ $# -gt 0 ]; do
    case "$1" in
        --dtls-port)   DTLS_PORT="${2:?}";   shift 2 ;;
        --wg-port)     WG_PORT="${2:?}";     shift 2 ;;
        --direct-port) DIRECT_PORT="${2:?}"; shift 2 ;;
        --raw-port)    RAW_PORT="${2:?}";    shift 2 ;;
        --dns)         DNS_SERVERS="${2:?}"; shift 2 ;;
        --binary)      LOCAL_BIN="${2:?}";   shift 2 ;;
        --sha256)      EXPECTED_SHA256="${2:?}"; shift 2 ;;
        --no-verify)   NO_VERIFY=1; shift ;;
        --http-user)   HTTP_USER="${2:?}";   shift 2 ;;
        --http-pass)   HTTP_PASS="${2:?}";   shift 2 ;;
        --nat-iface)   NAT_IFACE="${2:?}";   shift 2 ;;
        --yes|-y)      AUTO_YES=1; shift ;;
        -*)            die "Неизвестная опция: $1" ;;
        *)             PASSWORD="$1"; shift ;;
    esac
done

# ---------- базовые проверки ----------
check_root() {
    [ "$(id -u)" = "0" ] || die "Запустите скрипт от root."
}

check_openwrt() {
    [ -f /etc/openwrt_release ] || warn "Это не похоже на OpenWrt. Продолжаю, но осторожно."
    [ -s /etc/openwrt_release ] && grep -q 'OPENWRT_RELEASE' /etc/openwrt_release && \
        say "OpenWrt: $( . /etc/openwrt_release; echo "$OPENWRT_RELEASE" )"
}

# Бинарник v2 собран только для aarch64 (Routerich AX3000 и другие aarch64-роутеры)
check_arch() {
    arch="$(uname -m)"
    case "$arch" in
        aarch64|arm64) : ;;
        *) die "Архитектура $arch не поддерживается: есть только сборка v2 для aarch64. \
Скачайте бинарник для своей архитектуры и укажите его через --binary /путь/к/файлу" ;;
    esac
}

# TUN нужен wireguard-go внутри wdtt-server
check_tun() {
    if [ -e /dev/net/tun ]; then
        say "[ok] /dev/net/tun найден."
        return 0
    fi
    warn "/dev/net/tun отсутствует. Пытаюсь установить kmod-tun..."
    if command -v opkg >/dev/null 2>&1; then
        opkg update >/dev/null 2>&1 || warn "opkg update не удался (нет сети?)."
        opkg install kmod-tun >/dev/null 2>&1 || true
    fi
    [ -e /dev/net/tun ] || die "Нет /dev/net/tun. Установите пакет kmod-tun вручную и повторите."
    say "[ok] kmod-tun установлен."
}

# ---------- пароль ----------
gen_password() {
    p="$(cat /proc/sys/kernel/random/uuid 2>/dev/null | tr -d '-' | cut -c1-16)"
    [ -n "$p" ] || p="$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
    [ -n "$p" ] || p="$(head -c 8 /dev/urandom 2>/dev/null | hexdump -e '1/1 "%02x"' 2>/dev/null)"
    printf '%s' "$p"
}

ask_password() {
    [ "$AUTO_YES" = "1" ] && { PASSWORD="$(gen_password)"; return; }
    [ -t 0 ] || { PASSWORD="$(gen_password)"; return; }
    while :; do
        printf 'Главный пароль туннеля (латиница/цифры/_.!?:#/@,-): '
        IFS= read -r p1 || p1=""
        [ -n "$p1" ] || continue
        case "$p1" in
            *[!A-Za-z0-9_.!?:#/@,-]*) warn "Недопустимые символы."; continue ;;
        esac
        printf 'Повторите пароль: '
        IFS= read -r p2 || p2=""
        if [ "$p1" = "$p2" ]; then PASSWORD="$p1"; return; fi
        warn "Пароли не совпадают."
    done
}

# ---------- загрузка бинарника ----------
# Встраивает логин/пароль basic-auth в URL: https://host/p -> https://user:pass@host/p
auth_url() {
    [ -n "$HTTP_USER" ] || { printf '%s' "$1"; return; }
    scheme="${1%%://*}"
    rest="${1#*://}"
    printf '%s://%s:%s@%s' "$scheme" "$HTTP_USER" "$HTTP_PASS" "$rest"
}

fetch_file() {
    url="$1"; out="$2"
    if command -v curl >/dev/null 2>&1; then
        if [ -n "$HTTP_USER" ]; then
            curl -fsSL --connect-timeout 15 -u "$HTTP_USER:$HTTP_PASS" -o "$out" "$url" && return 0
        else
            curl -fsSL --connect-timeout 15 -o "$out" "$url" && return 0
        fi
    fi
    if command -v wget >/dev/null 2>&1; then
        if wget --help 2>/dev/null | grep -q -- '--user' && [ -n "$HTTP_USER" ]; then
            # полноценный GNU wget
            wget -q --user="$HTTP_USER" --password="$HTTP_PASS" -O "$out" "$url" && return 0
        fi
        if [ -n "$HTTP_USER" ]; then
            wget -q -O "$out" "$(auth_url "$url")" && return 0
        fi
        wget -q -O "$out" "$url" && return 0
    fi
    if command -v uclient-fetch >/dev/null 2>&1; then
        # uclient-fetch понимает basic-auth только внутри URL
        uclient-fetch -q -O "$out" "$(auth_url "$url")" && return 0
    fi
    return 1
}

verify_binary() {
    f="$1"
    [ "$NO_VERIFY" = "1" ] && { warn "Проверка суммы пропущена (--no-verify)."; return 0; }
    actual="$(sha256sum "$f" 2>/dev/null | awk '{print $1}')"
    [ -n "$actual" ] || { warn "sha256sum недоступен — пропускаю проверку."; return 0; }
    # 1) если скачался файл сумм — берём ожидание из него
    if [ -s /tmp/wdtt-sums.txt ]; then
        expected="$(grep 'wdtt-server' /tmp/wdtt-sums.txt | awk '{print $1}' | head -1)"
        [ -n "$expected" ] && EXPECTED_SHA256="$expected"
        rm -f /tmp/wdtt-sums.txt
    fi
    if [ -n "$EXPECTED_SHA256" ] && [ "$EXPECTED_SHA256" != "$actual" ]; then
        die "SHA256 не совпадает! ожидалось $EXPECTED_SHA256, получено $actual"
    fi
    say "[ok] SHA256 совпадает."
}

get_binary() {
    tmp_bin="/tmp/wdtt-server-v2.download"

    if [ -n "$LOCAL_BIN" ]; then
        [ -f "$LOCAL_BIN" ] || die "Локальный бинарник не найден: $LOCAL_BIN"
        cp "$LOCAL_BIN" "$tmp_bin"
        say "[ok] Использую локальный бинарник: $LOCAL_BIN"
    else
        case "$BINARY_URL" in
            ВСТАВЬТЕ_ССЫЛКУ_НА_wdtt-server-v2-aarch64|"")
                die "Не задана ссылка на бинарник! Откройте этот скрипт и вставьте URL \
в переменную BINARY_URL (см. блок 'ССЫЛКА ДЛЯ СКАЧИВАНИЯ' в шапке), \
либо запустите с --binary /путь/к/файлу" ;;
        esac
        say "Скачиваю wdtt-server-v2-aarch64 из $BINARY_URL ..."
        fetch_file "$BINARY_URL" "$tmp_bin" || \
            die "Не удалось скачать бинарник по ссылке $BINARY_URL. \
Проверьте доступность ссылки; если ресурс под паролем (nginx) — HTTP 401, \
задайте --http-user/--http-pass или WDTT_HTTP_USER/WDTT_HTTP_PASS. \
Также можно скопировать файл вручную и запустить с --binary /путь/к/файлу"
        say "[ok] Бинарник скачан."
        # опциональный файл сумм с того же ресурса
        case "$SUMS_URL" in
            ВСТАВЬТЕ_ССЫЛКУ_НА_SHA256SUMS-v2.txt|"") : ;;
            *) fetch_file "$SUMS_URL" /tmp/wdtt-sums.txt 2>/dev/null || \
                   warn "Не удалось скачать SHA256SUMS — сверю с хешем, вшитым в скрипт." ;;
        esac
        verify_binary "$tmp_bin"
    fi

    # проверка места во flash (бинарник ~9.2 МБ)
    free_kb="$(df -k /usr/bin 2>/dev/null | awk 'NR==2 {print $4}')"
    [ -n "$free_kb" ] && [ "$free_kb" -lt 12288 ] && \
        warn "Свободного места во flash мало: $((free_kb/1024)) МБ. Бинарник занимает ~10 МБ."

    chmod 755 "$tmp_bin"
    mv "$tmp_bin" "$BIN_PATH"
    say "[ok] Бинарник установлен: $BIN_PATH"
}

# ---------- конфиг ----------
write_config() {
    mkdir -p "$CONF_DIR"
    chmod 700 "$CONF_DIR"
    cat > "$ENV_FILE" <<EOF
# Конфигурация ${APP_NAME} v2 (OpenWrt)
WDTT_ARGS="-listen 0.0.0.0:${DTLS_PORT} -listen-direct 0.0.0.0:${DIRECT_PORT} -listen-raw 0.0.0.0:${RAW_PORT} -wg-port ${WG_PORT} -config-dir ${CONF_DIR} -password ${PASSWORD} -dns ${DNS_SERVERS}"
EOF
    chmod 600 "$ENV_FILE"
    say "[ok] Конфиг записан: $ENV_FILE"
    # пустая база паролей (сервер сам создаст diag.key и wg-keys.dat при старте)
    if [ ! -f "$CONF_DIR/passwords.json" ]; then
        printf '{}\n' > "$CONF_DIR/passwords.json"
        chmod 600 "$CONF_DIR/passwords.json"
        say "[ok] Создана пустая база паролей: $CONF_DIR/passwords.json"
    fi
    if [ "$AUTO_YES" = "1" ] || [ ! -t 0 ]; then
        say "------------------------------------------------------------------------------------------------"
        say "Главный пароль туннеля: ${PASSWORD}"
        say "Сохраните его — он нужен в клиенте WDTT (тот же пароль идёт и в WG-, и в raw-профиль)."
        say "------------------------------------------------------------------------------------------------"
    fi
}

# ---------- sysctl ----------
enable_forward() {
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    if ! grep -q '^net.ipv4.ip_forward=1' /etc/sysctl.conf 2>/dev/null; then
        echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf
    fi
    say "[ok] ip_forward включён."
}

# ---------- firewall (fw4) ----------
list_zones() {
    uci -q show firewall 2>/dev/null | grep '=zone$' | cut -d= -f1 | cut -d. -f2-
}

zone_name_by_id() { uci -q get "firewall.$1.name" 2>/dev/null; }

detect_wan_zone_id() {
    # 1) явные имена wan / wwan
    for cand in wan wwan; do
        for s in $(list_zones); do
            [ "$(zone_name_by_id "$s")" = "$cand" ] && { printf '%s' "$s"; return; }
        done
    done
    # 2) fallback: зона, чья сеть имеет proto dhcp/pppoe
    for s in $(list_zones); do
        nets="$(uci -q get "firewall.$s.network" 2>/dev/null)"
        for n in $nets; do
            proto="$(uci -q get "network.$n.proto" 2>/dev/null)"
            case "$proto" in
                dhcp|DHCP|pppoe|PPPoE) printf '%s' "$s"; return ;;
            esac
        done
    done
}

setup_firewall() {
    command -v uci >/dev/null 2>&1 || die "uci не найден."

    # чистим старые секции (идемпотентность)
    uci -q batch <<EOF || true
delete firewall.wdtt_zone
delete firewall.wdtt_fw_wan
delete firewall.wdtt_fw_lan
delete firewall.wdtt_in_udp
EOF

    # зона wdtt: два TUN-интерфейса v2-сервера, input/output/forward ACCEPT + masq
    uci batch <<EOF
set firewall.wdtt_zone=zone
set firewall.wdtt_zone.name=wdtt
set firewall.wdtt_zone.input=ACCEPT
set firewall.wdtt_zone.output=ACCEPT
set firewall.wdtt_zone.forward=ACCEPT
set firewall.wdtt_zone.masq=1
add_list firewall.wdtt_zone.device=${IFACE}
add_list firewall.wdtt_zone.device=${IFACE_RAW}
EOF

    wan_zone="$(detect_wan_zone_id)"
    if [ -n "$wan_zone" ]; then
        wan_name="$(zone_name_by_id "$wan_zone")"
        [ -n "$wan_name" ] || wan_name="$wan_zone"
        uci batch <<EOF
set firewall.wdtt_fw_wan=forwarding
set firewall.wdtt_fw_wan.name=wdtt-to-${wan_name}
set firewall.wdtt_fw_wan.src=wdtt
set firewall.wdtt_fw_wan.dest=${wan_name}
EOF
        say "[ok] Forward wdtt -> ${wan_name} добавлен."
    else
        warn "Не нашёл WAN-зону. Добавьте forward wdtt -> wan вручную через LuCI."
    fi

    # forward в LAN (чтобы клиент видел устройства роутера: zapret, tg proxy)
    lan_zone=""
    for s in $(list_zones); do
        [ "$(zone_name_by_id "$s")" = "lan" ] && lan_zone="$s" && break
    done
    if [ -n "$lan_zone" ]; then
        uci batch <<EOF
set firewall.wdtt_fw_lan=forwarding
set firewall.wdtt_fw_lan.name=wdtt-to-lan
set firewall.wdtt_fw_lan.src=wdtt
set firewall.wdtt_fw_lan.dest=lan
EOF
        say "[ok] Forward wdtt -> lan добавлен."
    fi

    # Входное правило: сервер слушает 0.0.0.0 на всех портах, а не на wdtt0,
    # поэтому нужен ACCEPT из wan-зоны на диапазон портов DTLS..RAW.
    # Внимание: у fw4 опция порта называется dest_port (dport молча игнорируется),
    # и правилу обязательны src + family, иначе fw4 поместит его в output-цепочку.
    min_p="$DTLS_PORT"; max_p="$DTLS_PORT"
    for p in "$WG_PORT" "$DIRECT_PORT" "$RAW_PORT"; do
        [ "$p" -lt "$min_p" ] && min_p="$p"
        [ "$p" -gt "$max_p" ] && max_p="$p"
    done
    uci batch <<FW4EOF
set firewall.wdtt_in_udp=rule
set firewall.wdtt_in_udp.name='Allow-WDTT'
set firewall.wdtt_in_udp.src='wan'
set firewall.wdtt_in_udp.family='ipv4'
set firewall.wdtt_in_udp.proto='udp'
set firewall.wdtt_in_udp.dest_port='${min_p}-${max_p}'
set firewall.wdtt_in_udp.target='ACCEPT'
FW4EOF
    say "[ok] Правило входа UDP ${min_p}-${max_p} из wan добавлено."

    uci commit firewall
    say "Перезапускаю firewall..."
    /etc/init.d/firewall restart >/dev/null 2>&1 || fw4 reload >/dev/null 2>&1 || \
        warn "Не удалось перезапустить firewall. Выполните: /etc/init.d/firewall restart"
    say "[ok] Firewall настроен (зона wdtt: ${IFACE}+${IFACE_RAW}, NAT, форвардинг ${SUBNET})."
}

# ---------- MSS clamp ----------
write_mss_clamp() {
    mkdir -p /etc/nftables.d
    cat > "$MSS_FILE" <<'EOF'
## MSS-clamp для туннелей WDTT (wdtt0 и wdttraw0, MTU 1280).
## Иначе крупные TCP-сегменты (YouTube, Instagram) попадают в чёрную дыру:
## мелкие сайты грузятся, тяжёлые — нет.
chain wdtt_mss_clamp {
	type filter hook forward priority mangle; policy accept;
	iifname { "wdtt0", "wdttraw0" } tcp flags syn tcp option maxseg size set 1200
	oifname { "wdtt0", "wdttraw0" } tcp flags syn tcp option maxseg size set 1200
}
EOF
    say "[ok] MSS-clamp записан: $MSS_FILE"
}

# ---------- init.d служба (procd) ----------
write_init() {
    cat > "$INIT_SCRIPT" <<'EOF'
#!/bin/sh /etc/rc.common
# WDTT server v2 (procd service)

START=99
STOP=10
USE_PROCD=1

PROG=/usr/bin/wdtt-server
ENV_FILE=/etc/wdtt/wdtt.env

start_service() {
    [ -x "$PROG" ] || return 1
    [ -f "$ENV_FILE" ] || return 1
    . "$ENV_FILE"
    # интерфейсы wdtt0/wdttraw0 создаёт сам wdtt-server (wireguard-go/TUN)
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    procd_open_instance wdtt
    procd_set_param command $PROG $WDTT_ARGS
    # автоперезапуск при падении: порог 30с, таймаут 5с, 5 попыток
    procd_set_param respawn 30 5 5
    procd_set_param stdout 1
    procd_set_param stderr 1
    procd_set_param file "$ENV_FILE"
    procd_close_instance
}

service_triggers() {
    procd_add_reload_trigger wdtt
}
EOF
    chmod 755 "$INIT_SCRIPT"
    /etc/init.d/wdtt enable
    say "[ok] Служба создана: $INIT_SCRIPT (автозапуск включён)"
}

start_service() {
    /etc/init.d/wdtt start >/dev/null 2>&1
    sleep 3
    if pidof wdtt-server >/dev/null 2>&1; then
        say "[ok] Служба запущена (pid $(pidof wdtt-server))."
    else
        warn "Процесс не запустился. Смотрите: logread -e wdtt"
        return 1
    fi
}

verify() {
    say "--- Проверка ---"
    pidof wdtt-server >/dev/null 2>&1 && say "[ok] wdtt-server работает." || warn "[!] wdtt-server НЕ работает."
    for i in "$IFACE" "$IFACE_RAW"; do
        if ip addr show "$i" >/dev/null 2>&1; then
            say "[ok] Интерфейс $i поднят:"
            ip addr show "$i" | sed 's/^/    /'
        else
            warn "[!] Интерфейс $i не найден (появится после запуска сервера)."
        fi
    done
    fw=$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)
    [ "$fw" = "1" ] && say "[ok] ip_forward = 1." || warn "[!] ip_forward = $fw"
    if command -v netstat >/dev/null 2>&1; then
        netstat -uln 2>/dev/null | grep -E "(${DTLS_PORT}|${WG_PORT}|${DIRECT_PORT}|${RAW_PORT})" | sed 's/^/    /'
    fi
    nft list ruleset 2>/dev/null | grep -q wdtt_mss_clamp && say "[ok] MSS-clamp применён." \
        || warn "[!] MSS-clamp пока не в ruleset (перезапустите firewall: /etc/init.d/firewall restart)."
}

# ---------- uninstall ----------
uninstall_wdtt() {
    check_root
    /etc/init.d/wdtt stop 2>/dev/null || true
    /etc/init.d/wdtt disable 2>/dev/null || true
    rm -f "$INIT_SCRIPT" "$BIN_PATH" "$ENV_FILE" "$MSS_FILE"
    uci -q batch <<EOF || true
delete firewall.wdtt_zone
delete firewall.wdtt_fw_wan
delete firewall.wdtt_fw_lan
delete firewall.wdtt_in_udp
EOF
    uci commit firewall 2>/dev/null || true
    /etc/init.d/firewall restart >/dev/null 2>&1 || true
    say "[ok] WDTT v2 удалён (данные сервера в $CONF_DIR можно удалить вручную: rm -rf $CONF_DIR)."
}

status_wdtt() {
    /etc/init.d/wdtt status 2>/dev/null || say "Служба не установлена."
    pidof wdtt-server >/dev/null 2>&1 && say "pid: $(pidof wdtt-server)"
    ip addr show "$IFACE" 2>/dev/null || true
    ip addr show "$IFACE_RAW" 2>/dev/null || true
    logread 2>/dev/null | grep -i wdtt | tail -5
}

# ---------- main ----------
check_root
check_openwrt

case "$action" in
    install)
        say "=== WDTT server v2 для OpenWrt (v${SCRIPT_VERSION}) ==="
        check_arch
        check_tun
        [ -n "$PASSWORD" ] || ask_password
        [ -n "$PASSWORD" ] || die "Не удалось получить пароль туннеля."
        get_binary
        write_config
        enable_forward
        setup_firewall
        write_mss_clamp
        write_init
        start_service
        verify
        say ""
        say "Готово. Подключение в клиенте WDTT (qWDTT):"
        say "  DTLS-порт: ${DTLS_PORT}/udp, raw-порт: ${RAW_PORT}/udp"
        say "  Пароль: один и тот же для WG- и raw-профилей, хранится в ${ENV_FILE}"
        say "  Статус:    /etc/init.d/wdtt status"
        say "  Логи:      logread -e wdtt"
        ;;
    uninstall) uninstall_wdtt ;;
    status)    status_wdtt ;;
esac
