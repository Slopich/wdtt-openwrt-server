#!/bin/sh
# wdtt-server for OpenWrt (fw4/nftables), by Slopich
# https://github.com/Slopich/wdtt-openwrt-server
#
# Usage:
#   sh install.sh [tunnel-password] [--dns SERVERS] [--nat-iface NAME] [--binary PATH] [--yes]
#   sh install.sh status | uninstall

set -u

REPO="https://github.com/Slopich/wdtt-openwrt-server"
BINARY_NAME="wdtt-server-aarch64"

BIN_PATH="/usr/bin/wdtt-server"
CONF_DIR="/etc/wdtt"
ENV_FILE="/etc/wdtt/wdtt.env"
INIT_SCRIPT="/etc/init.d/wdtt"
MSS_FILE="/etc/nftables.d/99-wdtt-mss.nft"
IFACE="wdtt0"
IFACE_RAW="wdttraw0"

DTLS_PORT="56000"
WG_PORT="56001"
DIRECT_PORT="56002"
RAW_PORT="56003"
DNS_SERVERS="8.8.8.8"
NAT_IFACE=""
LOCAL_BIN=""
PASSWORD=""
AUTO_YES=0

say()  { printf '%s\n' "$*"; }
warn() { printf '[!] %s\n' "$*"; }
die()  { printf '[x] %s\n' "$*" >&2; exit 1; }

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
        --nat-iface)   NAT_IFACE="${2:?}";   shift 2 ;;
        --yes|-y)      AUTO_YES=1; shift ;;
        -*)            die "Unknown option: $1" ;;
        *)             PASSWORD="$1"; shift ;;
    esac
done

[ "$(id -u)" = "0" ] || die "Run as root."
[ -f /etc/openwrt_release ] || warn "This does not look like OpenWrt. Continuing carefully."

arch="$(uname -m)"
case "$arch" in
    aarch64|arm64) : ;;
    *) die "Unsupported architecture: $arch (only aarch64 builds are published)." ;;
esac

if [ ! -e /dev/net/tun ]; then
    warn "/dev/net/tun missing, installing kmod-tun..."
    opkg update >/dev/null 2>&1 || warn "opkg update failed (no network?)."
    opkg install kmod-tun >/dev/null 2>&1 || true
    [ -e /dev/net/tun ] || die "No /dev/net/tun. Install kmod-tun manually and retry."
fi

gen_password() {
    p="$(od -An -N8 -tx1 /dev/urandom 2>/dev/null | tr -d ' \n')"
    [ -n "$p" ] || p="$(cat /proc/sys/kernel/random/uuid 2>/dev/null | tr -d '-' | cut -c1-16)"
    printf '%s' "$p"
}

ask_password() {
    [ "$AUTO_YES" = "1" ] && { PASSWORD="$(gen_password)"; return; }
    [ -t 0 ] || { PASSWORD="$(gen_password)"; return; }
    while :; do
        printf 'Tunnel password (latin/digits/_.!?:#/@,-): '
        IFS= read -r p1 || p1=""
        [ -n "$p1" ] || continue
        printf 'Repeat password: '
        IFS= read -r p2 || p2=""
        [ "$p1" = "$p2" ] && { PASSWORD="$p1"; return; }
        warn "Passwords do not match."
    done
}

get_binary() {
    tmp_bin="/tmp/wdtt-server.download"

    if [ -n "$LOCAL_BIN" ]; then
        [ -f "$LOCAL_BIN" ] || die "Local binary not found: $LOCAL_BIN"
        cp "$LOCAL_BIN" "$tmp_bin"
    else
        url="$REPO/releases/latest/download/$BINARY_NAME"
        say "Downloading $BINARY_NAME ..."
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL --connect-timeout 15 -o "$tmp_bin" "$url" || die "Download failed: $url"
        elif command -v wget >/dev/null 2>&1; then
            wget -q -O "$tmp_bin" "$url" || die "Download failed: $url"
        elif command -v uclient-fetch >/dev/null 2>&1; then
            uclient-fetch -q -O "$tmp_bin" "$url" || die "Download failed: $url"
        else
            die "Need curl, wget or uclient-fetch to download the binary."
        fi
        say "[ok] Binary downloaded."
    fi

    free_kb="$(df -k /usr/bin 2>/dev/null | awk 'NR==2 {print $4}')"
    [ -n "$free_kb" ] && [ "$free_kb" -lt 12288 ] && \
        warn "Low flash space: $((free_kb/1024)) MB free, binary needs ~10 MB."

    chmod 755 "$tmp_bin"
    mv "$tmp_bin" "$BIN_PATH"
    say "[ok] Installed: $BIN_PATH"
}

write_config() {
    mkdir -p "$CONF_DIR"
    chmod 700 "$CONF_DIR"
    cat > "$ENV_FILE" <<EOF
WDTT_ARGS="-listen 0.0.0.0:${DTLS_PORT} -listen-direct 0.0.0.0:${DIRECT_PORT} -listen-raw 0.0.0.0:${RAW_PORT} -wg-port ${WG_PORT} -config-dir ${CONF_DIR} -password ${PASSWORD} -dns ${DNS_SERVERS}"
EOF
    chmod 600 "$ENV_FILE"
    [ -n "$NAT_IFACE" ] && echo "WDTT_NAT_IFACE=$NAT_IFACE" >> "$ENV_FILE"
    say "[ok] Config written: $ENV_FILE"

    if [ ! -f "$CONF_DIR/passwords.json" ]; then
        printf '{}\n' > "$CONF_DIR/passwords.json"
        chmod 600 "$CONF_DIR/passwords.json"
    fi

    say "------------------------------------------------------------"
    say "Tunnel password: ${PASSWORD}"
    say "Save it — the same password is used in the client app."
    say "------------------------------------------------------------"
}

enable_forward() {
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    grep -q '^net.ipv4.ip_forward=1' /etc/sysctl.conf 2>/dev/null || \
        echo 'net.ipv4.ip_forward=1' >> /etc/sysctl.conf
}

list_zones() {
    uci -q show firewall 2>/dev/null | grep '=zone$' | cut -d= -f1 | cut -d. -f2-
}

zone_name_by_id() { uci -q get "firewall.$1.name" 2>/dev/null; }

detect_wan_zone_id() {
    for cand in wan wwan; do
        for s in $(list_zones); do
            [ "$(zone_name_by_id "$s")" = "$cand" ] && { printf '%s' "$s"; return; }
        done
    done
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
    command -v uci >/dev/null 2>&1 || die "uci not found."

    uci -q batch <<EOF || true
delete firewall.wdtt_zone
delete firewall.wdtt_fw_wan
delete firewall.wdtt_fw_lan
delete firewall.wdtt_in_udp
EOF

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
    else
        warn "WAN zone not found, add forward wdtt -> wan manually in LuCI."
    fi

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
    fi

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

    uci commit firewall
    /etc/init.d/firewall restart >/dev/null 2>&1 || fw4 reload >/dev/null 2>&1 || \
        warn "Firewall restart failed: /etc/init.d/firewall restart"
    say "[ok] Firewall configured."
}

write_mss_clamp() {
    mkdir -p /etc/nftables.d
    cat > "$MSS_FILE" <<'EOF'
chain wdtt_mss_clamp {
	type filter hook forward priority mangle; policy accept;
	iifname { "wdtt0", "wdttraw0" } tcp flags syn tcp option maxseg size set 1200
	oifname { "wdtt0", "wdttraw0" } tcp flags syn tcp option maxseg size set 1200
}
EOF
    say "[ok] MSS-clamp written: $MSS_FILE"
}

write_init() {
    cat > "$INIT_SCRIPT" <<'EOF'
#!/bin/sh /etc/rc.common
# wdtt-server (procd service)

START=99
STOP=10
USE_PROCD=1

PROG=/usr/bin/wdtt-server
ENV_FILE=/etc/wdtt/wdtt.env

start_service() {
    [ -x "$PROG" ] || return 1
    [ -f "$ENV_FILE" ] || return 1
    . "$ENV_FILE"
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    procd_open_instance wdtt
    procd_set_param command $PROG $WDTT_ARGS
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
}

start_service() {
    /etc/init.d/wdtt start >/dev/null 2>&1
    sleep 3
    if pidof wdtt-server >/dev/null 2>&1; then
        say "[ok] Service running (pid $(pidof wdtt-server))."
    else
        warn "Service did not start. Check: logread -e wdtt"
        return 1
    fi
}

verify() {
    pidof wdtt-server >/dev/null 2>&1 && say "[ok] wdtt-server running." || warn "[!] wdtt-server NOT running."
    [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ] && say "[ok] ip_forward = 1."
    nft list ruleset 2>/dev/null | grep -q wdtt_mss_clamp && say "[ok] MSS-clamp applied." || \
        warn "[!] MSS-clamp not in ruleset yet: /etc/init.d/firewall restart"
}

uninstall_wdtt() {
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

    # runtime nft-таблицы, которые сервер создаёт сам при старте
    # (NAT/forward/mss-clamp) — их не видно в uci, чистим вручную
    for pair in "ip wdtt" "ip wdttraw" "inet wdtt" "inet wdttraw" "inet wdttraw_mangle"; do
        set -- $pair
        nft flush table $1 $2 2>/dev/null || true
        nft delete table $1 $2 2>/dev/null || true
    done
    # Allow-WDTT rule from old manual setups (not created by this installer)
    for s in $(uci -q show firewall 2>/dev/null | grep "=rule$" | cut -d= -f1 | cut -d. -f2-); do
        [ "$(uci -q get "firewall.$s.name")" = "wdtt" ] && uci -q delete "firewall.$s"
    done
    uci commit firewall 2>/dev/null || true
    /etc/init.d/firewall restart >/dev/null 2>&1 || true

    rm -rf "$CONF_DIR"
    say "[ok] Uninstalled completely (files, firewall, nft, data)."
}

status_wdtt() {
    /etc/init.d/wdtt status 2>/dev/null || say "Service not installed."
    pidof wdtt-server >/dev/null 2>&1 && say "pid: $(pidof wdtt-server)"
    ip addr show "$IFACE" 2>/dev/null || true
    ip addr show "$IFACE_RAW" 2>/dev/null || true
    logread 2>/dev/null | grep -i wdtt | tail -5
}

case "$action" in
    install)
        say "=== wdtt-server installer (OpenWrt) ==="
        [ -n "$PASSWORD" ] || ask_password
        [ -n "$PASSWORD" ] || die "No tunnel password."
        get_binary
        write_config
        enable_forward
        setup_firewall
        write_mss_clamp
        write_init
        start_service
        verify
        say ""
        say "Done. In the client app (qWDTT) use server address + tunnel password."
        say "Status:  /etc/init.d/wdtt status"
        say "Logs:    logread -e wdtt"
        ;;
    uninstall) uninstall_wdtt ;;
    status)    status_wdtt ;;
esac
