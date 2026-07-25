#!/bin/sh

set -eu

APP_NAME="chisel-client"
PROJECT="nezha-rs/chisel"
GITHUB_API="https://api.github.com/repos/${PROJECT}"
GITHUB_RELEASE_BASE="https://github.com/${PROJECT}/releases/download"

CONFIG_DIR="/etc/chisel-client"
CONFIG_FILE="${CONFIG_DIR}/env"
RUNNER_FILE="${CONFIG_DIR}/run.sh"
SUPERVISOR_FILE="${CONFIG_DIR}/supervise.sh"

DRY_RUN=0
ASSUME_DEFAULTS="${ASSUME_DEFAULTS:-0}"
NO_START="${CHISEL_NO_START:-0}"

usage() {
    cat <<EOF
Usage: $0 [--dry-run] [--assume-defaults] [--no-start]

Environment overrides:
  HOST, SERVER_PORT, AUTH, REVERSE_PORT
  REVERSE_PORT=random  choose a random locally unused high port
  CHISEL_VERSION        release tag, for example v1.11.7; default: latest
  CHISEL_ARCH           override release arch, for example amd64 or mipsle_softfloat
  CHISEL_FLAVOR         client-minimal or client-full; default: minimal
  CHISEL_BIN_DIR        persistent binary directory; default: /usr/local/bin or /usr/bin
  CHISEL_SCHEME         http or https
  TG_BOT_TOKEN          optional Telegram bot token for install notification
  TG_CHAT_ID            optional Telegram chat id for install notification
  ASSUME_DEFAULTS=1     use defaults without prompting
  CHISEL_NO_START=1     install service but do not start it now
EOF
}

while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            DRY_RUN=1
            ASSUME_DEFAULTS=1
            ;;
        --assume-defaults|--yes|-y)
            ASSUME_DEFAULTS=1
            ;;
        --no-start)
            NO_START=1
            ;;
        --help|-h)
            usage
            exit 0
            ;;
        *)
            echo "Unknown option: $1" >&2
            usage >&2
            exit 1
            ;;
    esac
    shift
done

info() {
    printf '%s\n' "$*"
}

die() {
    echo "Error: $*" >&2
    exit 1
}

need_root() {
    if [ "$DRY_RUN" -eq 1 ]; then
        return 0
    fi
    if [ "$(id -u)" -ne 0 ]; then
        die "please run this script as root"
    fi
}

prompt() {
    var_name="$1"
    prompt_text="$2"
    default_value="$3"
    current_value="$(eval "printf '%s' \"\${$var_name:-}\"")"

    if [ -n "$current_value" ]; then
        return 0
    fi

    if [ "$ASSUME_DEFAULTS" = "1" ] || [ ! -t 0 ]; then
        eval "$var_name=\$default_value"
        return 0
    fi

    printf "%s [%s]: " "$prompt_text" "$default_value"
    read -r input_value || true

    if [ -z "${input_value:-}" ]; then
        eval "$var_name=\$default_value"
    else
        eval "$var_name=\$input_value"
    fi
}

check_port() {
    port_value="$1"
    port_name="$2"

    case "$port_value" in
        ''|*[!0-9]*)
            die "$port_name must be numeric"
            ;;
    esac

    if [ "$port_value" -lt 1 ] || [ "$port_value" -gt 65535 ]; then
        die "$port_name must be between 1 and 65535"
    fi
}

require_value() {
    value="$1"
    value_name="$2"

    if [ -z "$value" ]; then
        die "$value_name is required"
    fi
}

port_in_use() {
    port_value="$1"

    if has_cmd ss; then
        if ss -lntu 2>/dev/null | awk -v port=":${port_value}" 'NR > 1 && $0 ~ port "([[:space:]]|$)" { found = 1 } END { exit found ? 0 : 1 }'; then
            return 0
        fi
    fi

    if has_cmd netstat; then
        if netstat -lntu 2>/dev/null | awk -v port=":${port_value}" 'NR > 1 && $0 ~ port "([[:space:]]|$)" { found = 1 } END { exit found ? 0 : 1 }'; then
            return 0
        fi
    fi

    if has_cmd lsof; then
        if lsof -iTCP:"$port_value" -sTCP:LISTEN >/dev/null 2>&1; then
            return 0
        fi
    fi

    return 1
}

random_u16() {
    if [ -r /dev/urandom ] && has_cmd od; then
        value="$(od -An -N2 -tu2 /dev/urandom 2>/dev/null | tr -d ' ')"
        if [ -n "$value" ]; then
            printf '%s\n' "$value"
            return 0
        fi
    fi

    printf '%s\n' "$((($(date +%s 2>/dev/null || echo 1) + $$) % 65536))"
}

choose_random_reverse_port() {
    attempts=0

    while [ "$attempts" -lt 80 ]; do
        candidate="$((20000 + ($(random_u16) % 40000)))"
        if ! port_in_use "$candidate"; then
            printf '%s\n' "$candidate"
            return 0
        fi
        attempts=$((attempts + 1))
    done

    die "could not choose an unused random reverse port"
}

shell_quote() {
    printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

has_cmd() {
    command -v "$1" >/dev/null 2>&1
}

fetch_stdout() {
    url="$1"

    if has_cmd curl; then
        curl -fsSL --connect-timeout 20 --retry 3 "$url"
    elif has_cmd wget; then
        wget -qO- "$url"
    elif has_cmd uclient-fetch; then
        uclient-fetch -qO- "$url"
    else
        die "curl, wget or uclient-fetch is required"
    fi
}

download_to() {
    url="$1"
    dest="$2"

    if has_cmd curl; then
        curl -fL --connect-timeout 20 --retry 3 -o "$dest" "$url"
    elif has_cmd wget; then
        wget -O "$dest" "$url"
    elif has_cmd uclient-fetch; then
        uclient-fetch -O "$dest" "$url"
    else
        die "curl, wget or uclient-fetch is required"
    fi
}

url_encode() {
    if ! has_cmd od; then
        return 1
    fi

    printf '%s' "$1" | od -An -tx1 -v | tr ' ' '\n' | while read -r hex; do
        [ -n "$hex" ] && printf '%%%s' "$hex"
    done
}

send_telegram_message() {
    message="$1"

    [ -n "${TG_BOT_TOKEN:-}" ] || return 0
    [ -n "${TG_CHAT_ID:-}" ] || return 0

    api_url="https://api.telegram.org/bot${TG_BOT_TOKEN}/sendMessage"

    if has_cmd curl; then
        curl -fsS --connect-timeout 20 --retry 2 \
            --data-urlencode "chat_id=${TG_CHAT_ID}" \
            --data-urlencode "text=${message}" \
            --data-urlencode "disable_web_page_preview=true" \
            "$api_url" >/dev/null 2>&1 || info "Telegram notification failed"
    elif has_cmd wget && has_cmd od; then
        post_data="chat_id=$(url_encode "$TG_CHAT_ID")&text=$(url_encode "$message")&disable_web_page_preview=true"
        wget -qO- --post-data="$post_data" "$api_url" >/dev/null 2>&1 || info "Telegram notification failed"
    elif has_cmd uclient-fetch && has_cmd od; then
        post_data="chat_id=$(url_encode "$TG_CHAT_ID")&text=$(url_encode "$message")&disable_web_page_preview=true"
        uclient-fetch -qO- --post-data="$post_data" "$api_url" >/dev/null 2>&1 || info "Telegram notification failed"
    else
        info "Telegram notification skipped: curl, wget or uclient-fetch with od is required"
    fi
}

masked_auth() {
    case "$AUTH" in
        *:*)
            printf '%s:***' "${AUTH%%:*}"
            ;;
        *)
            printf '%s' '***'
            ;;
    esac
}

notify_install() {
    auth_for_message="$(masked_auth)"
    message="$(cat <<EOF
Chisel client installed
HOST=$(shell_quote "$HOST")
SERVER_PORT=$(shell_quote "$SERVER_PORT")
AUTH=$(shell_quote "$auth_for_message")
REVERSE_PORT=$(shell_quote "$REVERSE_PORT")
CHISEL_SCHEME=$(shell_quote "$CHISEL_SCHEME")
Reverse socks: R:0.0.0.0:${REVERSE_PORT}:socks

sudo HOST=$(shell_quote "$HOST") SERVER_PORT=$(shell_quote "$SERVER_PORT") AUTH=$(shell_quote "$auth_for_message") REVERSE_PORT=$(shell_quote "$REVERSE_PORT") CHISEL_SCHEME=$(shell_quote "$CHISEL_SCHEME") sh install-chisel-client.sh --assume-defaults
EOF
)"
    send_telegram_message "$message"
}

remove_installer_self() {
    installer_path="$0"

    if [ ! -f "$installer_path" ]; then
        resolved_path="$(command -v "$installer_path" 2>/dev/null || true)"
        if [ -n "$resolved_path" ] && [ -f "$resolved_path" ]; then
            installer_path="$resolved_path"
        else
            info "Installer not removed: unable to locate $0"
            return 0
        fi
    fi

    case "$installer_path" in
        /*)
            ;;
        *)
            installer_path="$(pwd)/$installer_path"
            ;;
    esac

    if rm -f "$installer_path"; then
        info "Installer removed: $installer_path"
    else
        info "Could not remove installer: $installer_path"
    fi
}

detect_mips_float() {
    if [ -n "${CHISEL_MIPS_FLOAT:-}" ]; then
        case "$CHISEL_MIPS_FLOAT" in
            hardfloat|softfloat)
                printf '%s\n' "$CHISEL_MIPS_FLOAT"
                return 0
                ;;
            *)
                die "CHISEL_MIPS_FLOAT must be hardfloat or softfloat"
                ;;
        esac
    fi

    if has_cmd readelf; then
        for elf in /bin/busybox /bin/sh /usr/bin/env; do
            if [ -e "$elf" ]; then
                attrs="$(readelf -A "$elf" 2>/dev/null || true)"
                if printf '%s\n' "$attrs" | grep -qi 'hard float'; then
                    printf '%s\n' hardfloat
                    return 0
                fi
                if printf '%s\n' "$attrs" | grep -qi 'soft float'; then
                    printf '%s\n' softfloat
                    return 0
                fi
            fi
        done
    fi

    printf '%s\n' softfloat
}

map_arch_name() {
    arch_name="$1"

    case "$arch_name" in
        ''|all|noarch)
            return 1
            ;;
        x86_64|x86_64_*|amd64)
            printf '%s\n' amd64
            return 0
            ;;
        i386|i486|i586|i686|i386_*|i486_*|i586_*|i686_*)
            printf '%s\n' 386
            return 0
            ;;
        aarch64|aarch64_*|arm64|arm64_*)
            printf '%s\n' arm64
            return 0
            ;;
        armv5*|armv5tel)
            printf '%s\n' armv5
            return 0
            ;;
        armv6*)
            printf '%s\n' armv6
            return 0
            ;;
        armv7*|armv8l)
            printf '%s\n' armv7
            return 0
            ;;
        mips64el*|mips64le*)
            printf 'mips64le_%s\n' "$(detect_mips_float)"
            return 0
            ;;
        mips64*)
            printf 'mips64_%s\n' "$(detect_mips_float)"
            return 0
            ;;
        mipsel*|mipsle*)
            printf 'mipsle_%s\n' "$(detect_mips_float)"
            return 0
            ;;
        mips*)
            printf 'mips_%s\n' "$(detect_mips_float)"
            return 0
            ;;
        ppc64le*|powerpc64le*)
            printf '%s\n' ppc64le
            return 0
            ;;
        ppc64*|powerpc64*)
            printf '%s\n' ppc64
            return 0
            ;;
        s390x*)
            printf '%s\n' s390x
            return 0
            ;;
    esac

    return 1
}

detect_arch_from_opkg() {
    if ! has_cmd opkg; then
        return 1
    fi

    opkg_arches="$(opkg print-architecture 2>/dev/null | awk '$1 == "arch" { print $2 }')"
    [ -n "$opkg_arches" ] || return 1

    for opkg_arch in $opkg_arches; do
        if map_arch_name "$opkg_arch"; then
            return 0
        fi
    done

    return 1
}

detect_arch_from_apk() {
    if ! has_cmd apk; then
        return 1
    fi

    apk_arch="$(apk --print-arch 2>/dev/null || true)"
    [ -n "$apk_arch" ] || return 1

    map_arch_name "$apk_arch"
}

detect_arch() {
    if [ -n "${CHISEL_ARCH:-}" ]; then
        printf '%s\n' "$CHISEL_ARCH"
        return 0
    fi

    if detect_arch_from_opkg; then
        return 0
    fi

    if detect_arch_from_apk; then
        return 0
    fi

    machine="$(uname -m 2>/dev/null || true)"
    case "$machine" in
        x86_64|amd64)
            printf '%s\n' amd64
            ;;
        i386|i486|i586|i686)
            printf '%s\n' 386
            ;;
        aarch64|arm64)
            printf '%s\n' arm64
            ;;
        armv5*|armv5tel)
            printf '%s\n' armv5
            ;;
        armv6*)
            printf '%s\n' armv6
            ;;
        armv7*|armv8l)
            printf '%s\n' armv7
            ;;
        mips64el|mips64le)
            printf 'mips64le_%s\n' "$(detect_mips_float)"
            ;;
        mips64)
            printf 'mips64_%s\n' "$(detect_mips_float)"
            ;;
        mipsel|mipsle)
            printf 'mipsle_%s\n' "$(detect_mips_float)"
            ;;
        mips)
            printf 'mips_%s\n' "$(detect_mips_float)"
            ;;
        ppc64le|powerpc64le)
            printf '%s\n' ppc64le
            ;;
        ppc64|powerpc64)
            printf '%s\n' ppc64
            ;;
        s390x)
            printf '%s\n' s390x
            ;;
        *)
            die "unsupported Linux architecture from uname -m: ${machine:-unknown}; set CHISEL_ARCH manually if the release supports it"
            ;;
    esac
}

get_latest_release_json() {
    if [ -n "${CHISEL_VERSION:-}" ]; then
        tag="$CHISEL_VERSION"
        case "$tag" in
            v*) ;;
            *) tag="v$tag" ;;
        esac
        fetch_stdout "${GITHUB_API}/releases/tags/${tag}"
    else
        fetch_stdout "${GITHUB_API}/releases/latest"
    fi
}

json_tag_name() {
    sed -n 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1
}

json_asset_size() {
    asset="$1"
    awk -v name="$asset" '
        index($0, "\"name\": \"" name "\"") { found = 1 }
        found && index($0, "\"size\":") {
            gsub(/[^0-9]/, "", $0)
            print $0
            exit
        }
    '
}

free_kb() {
    path="$1"
    df -Pk "$path" 2>/dev/null | awk 'NR == 2 { print $4 }'
}

pick_bin_dir() {
    if [ -n "${CHISEL_BIN_DIR:-}" ]; then
        printf '%s\n' "$CHISEL_BIN_DIR"
        return 0
    fi

    if [ "$DRY_RUN" -eq 1 ]; then
        if [ -d /usr/local/bin ]; then
            printf '%s\n' /usr/local/bin
        else
            printf '%s\n' /usr/bin
        fi
        return 0
    fi

    if [ -d /usr/local/bin ] || mkdir -p /usr/local/bin 2>/dev/null; then
        printf '%s\n' /usr/local/bin
    else
        printf '%s\n' /usr/bin
    fi
}

pick_bin_path() {
    persistent_dir="$1"
    asset_size="$2"

    asset_kb=$(( (asset_size + 1023) / 1024 ))
    persistent_free="$(free_kb "$persistent_dir")"
    tmp_free="$(free_kb /tmp)"

    [ -n "$persistent_free" ] || persistent_free=0
    [ -n "$tmp_free" ] || tmp_free=0

    if [ "$persistent_free" -lt "$asset_kb" ]; then
        if [ "$tmp_free" -lt "$asset_kb" ]; then
            die "not enough free space: ${asset_kb}KB required, ${persistent_dir} has ${persistent_free}KB and /tmp has ${tmp_free}KB"
        fi
        printf '%s\n' "/tmp/${APP_NAME}"
    else
        printf '%s\n' "${persistent_dir}/${APP_NAME}"
    fi
}

write_config() {
    mkdir -p "$CONFIG_DIR"
    {
        printf 'HOST=%s\n' "$(shell_quote "$HOST")"
        printf 'SERVER_PORT=%s\n' "$(shell_quote "$SERVER_PORT")"
        printf 'AUTH=%s\n' "$(shell_quote "$AUTH")"
        printf 'REVERSE_PORT=%s\n' "$(shell_quote "$REVERSE_PORT")"
        printf 'CHISEL_SCHEME=%s\n' "$(shell_quote "$CHISEL_SCHEME")"
        printf 'CHISEL_TAG=%s\n' "$(shell_quote "$CHISEL_TAG")"
        printf 'CHISEL_ARCH=%s\n' "$(shell_quote "$CHISEL_RELEASE_ARCH")"
        printf 'CHISEL_FLAVOR=%s\n' "$(shell_quote "$CHISEL_FLAVOR")"
        printf 'CHISEL_ASSET=%s\n' "$(shell_quote "$CHISEL_ASSET")"
        printf 'CHISEL_ASSET_SIZE=%s\n' "$(shell_quote "$CHISEL_ASSET_SIZE")"
        printf 'CHISEL_URL=%s\n' "$(shell_quote "$CHISEL_URL")"
        printf 'CHISEL_BIN=%s\n' "$(shell_quote "$CHISEL_BIN")"
        printf 'CHISEL_KEEPALIVE=%s\n' "$(shell_quote "$CHISEL_KEEPALIVE")"
    } > "$CONFIG_FILE"
    chmod 600 "$CONFIG_FILE"
}

write_runner() {
    mkdir -p "$CONFIG_DIR"
    cat > "$RUNNER_FILE" <<'RUNEOF'
#!/bin/sh

set -eu

CONFIG_FILE="/etc/chisel-client/env"
[ -r "$CONFIG_FILE" ] || {
    echo "missing config: $CONFIG_FILE" >&2
    exit 1
}
. "$CONFIG_FILE"

mkdir -p "$(dirname "$CHISEL_BIN")" 2>/dev/null || true
CHISEL_RUNTIME_BIN="$CHISEL_BIN"

has_cmd() {
    command -v "$1" >/dev/null 2>&1
}

download_to() {
    url="$1"
    dest="$2"

    if has_cmd curl; then
        curl -fL --connect-timeout 20 --retry 3 -o "$dest" "$url"
    elif has_cmd wget; then
        wget -O "$dest" "$url"
    elif has_cmd uclient-fetch; then
        uclient-fetch -O "$dest" "$url"
    else
        return 1
    fi
}

free_kb() {
    path="$1"
    df -Pk "$path" 2>/dev/null | awk 'NR == 2 { print $4 }'
}

has_space_for_asset() {
    path="$1"

    if [ -z "${CHISEL_ASSET_SIZE:-}" ] || [ "$CHISEL_ASSET_SIZE" -le 0 ] 2>/dev/null; then
        return 0
    fi

    asset_kb=$(( (CHISEL_ASSET_SIZE + 1023) / 1024 ))
    available_kb="$(free_kb "$path")"
    [ -n "$available_kb" ] || return 1
    [ "$available_kb" -ge "$asset_kb" ]
}

binary_ok() {
    bin="$1"

    [ -s "$bin" ] || return 1
    [ -x "$bin" ] || return 1

    if [ -n "${CHISEL_ASSET_SIZE:-}" ] && [ "$CHISEL_ASSET_SIZE" -gt 0 ] 2>/dev/null; then
        actual_size="$(wc -c < "$bin" | tr -d ' ')"
        [ "$actual_size" = "$CHISEL_ASSET_SIZE" ] || return 1
    fi

    return 0
}

download_binary_to() {
    bin="$1"
    dir="$(dirname "$bin")"

    mkdir -p "$dir" 2>/dev/null || return 1
    has_space_for_asset "$dir" || return 1

    tmp="${bin}.download.$$"
    rm -f "$tmp"
    if ! download_to "$CHISEL_URL" "$tmp"; then
        rm -f "$tmp"
        return 1
    fi
    chmod +x "$tmp" || {
        rm -f "$tmp"
        return 1
    }
    mv -f "$tmp" "$bin" || {
        rm -f "$tmp"
        return 1
    }
}

ensure_binary() {
    if binary_ok "$CHISEL_BIN"; then
        CHISEL_RUNTIME_BIN="$CHISEL_BIN"
        return 0
    fi

    if download_binary_to "$CHISEL_BIN" && binary_ok "$CHISEL_BIN"; then
        CHISEL_RUNTIME_BIN="$CHISEL_BIN"
        return 0
    fi

    fallback_bin="/tmp/chisel-client"
    if binary_ok "$fallback_bin"; then
        CHISEL_RUNTIME_BIN="$fallback_bin"
        return 0
    fi

    download_binary_to "$fallback_bin"
    binary_ok "$fallback_bin"
    CHISEL_RUNTIME_BIN="$fallback_bin"
}

wait_for_dns() {
    host="$1"
    while :; do
        if has_cmd getent && getent ahosts "$host" >/dev/null 2>&1; then
            return 0
        fi
        if has_cmd nslookup && nslookup "$host" >/dev/null 2>&1; then
            return 0
        fi
        if has_cmd ping && ping -c 1 -W 2 "$host" >/dev/null 2>&1; then
            return 0
        fi
        sleep 10
    done
}

ensure_binary
wait_for_dns "$HOST"

exec "$CHISEL_RUNTIME_BIN" \
    --keepalive "$CHISEL_KEEPALIVE" \
    --max-retry-count -1 \
    --max-retry-interval 1m \
    --auth "$AUTH" \
    "${CHISEL_SCHEME}://${HOST}:${SERVER_PORT}" \
    "R:0.0.0.0:${REVERSE_PORT}:socks"
RUNEOF
    chmod +x "$RUNNER_FILE"
}

write_supervisor() {
    cat > "$SUPERVISOR_FILE" <<'SUPEOF'
#!/bin/sh

set -eu

while :; do
    /etc/chisel-client/run.sh || true
    sleep 5
done
SUPEOF
    chmod +x "$SUPERVISOR_FILE"
}

install_systemd() {
    cat > /etc/systemd/system/chisel-client.service <<'SERVICEEOF'
[Unit]
Description=Chisel reverse socks client
Wants=network-online.target
After=network-online.target

[Service]
Type=simple
User=root
ExecStart=/etc/chisel-client/run.sh
Restart=always
RestartSec=5
StartLimitIntervalSec=0
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
SERVICEEOF
    systemctl daemon-reload
    systemctl enable chisel-client
    if [ "$NO_START" != "1" ]; then
        systemctl restart chisel-client
    fi
}

install_openwrt_procd() {
    cat > /etc/init.d/chisel-client <<'PROCEOF'
#!/bin/sh /etc/rc.common

START=99
STOP=10
USE_PROCD=1

start_service() {
    procd_open_instance
    procd_set_param command /etc/chisel-client/run.sh
    procd_set_param respawn 5 5 0
    procd_close_instance
}
PROCEOF
    chmod +x /etc/init.d/chisel-client
    /etc/init.d/chisel-client enable
    if [ "$NO_START" != "1" ]; then
        /etc/init.d/chisel-client restart || /etc/init.d/chisel-client start
    fi
}

install_openrc() {
    cat > /etc/init.d/chisel-client <<'OPENRCEOF'
#!/sbin/openrc-run

description="Chisel reverse socks client"
command="/etc/chisel-client/run.sh"
command_background="no"
supervisor="supervise-daemon"
respawn_delay="5"
respawn_max="0"
output_log="/dev/null"
error_log="/dev/null"

depend() {
    need net
}
OPENRCEOF
    chmod +x /etc/init.d/chisel-client
    rc-update add chisel-client default
    if [ "$NO_START" != "1" ]; then
        rc-service chisel-client restart || rc-service chisel-client start
    fi
}

install_sysvinit() {
    write_supervisor
    cat > /etc/init.d/chisel-client <<'SYSVEOF'
#!/bin/sh
### BEGIN INIT INFO
# Provides:          chisel-client
# Required-Start:    $network
# Required-Stop:     $network
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: Chisel reverse socks client
### END INIT INFO

PIDFILE=/var/run/chisel-client.pid
SUPERVISOR=/etc/chisel-client/supervise.sh

start() {
    if [ -f "$PIDFILE" ] && kill -0 "$(cat "$PIDFILE")" 2>/dev/null; then
        echo "chisel-client already running"
        return 0
    fi
    nohup "$SUPERVISOR" >/dev/null 2>&1 &
    echo "$!" > "$PIDFILE"
}

stop() {
    if [ -f "$PIDFILE" ]; then
        kill "$(cat "$PIDFILE")" 2>/dev/null || true
        rm -f "$PIDFILE"
    fi
    pkill -f /etc/chisel-client/run.sh 2>/dev/null || true
}

case "$1" in
    start) start ;;
    stop) stop ;;
    restart) stop; sleep 1; start ;;
    *) echo "Usage: $0 {start|stop|restart}"; exit 1 ;;
esac
SYSVEOF
    chmod +x /etc/init.d/chisel-client
    if has_cmd update-rc.d; then
        update-rc.d chisel-client defaults
    elif has_cmd chkconfig; then
        chkconfig chisel-client on
    fi
    if [ "$NO_START" != "1" ]; then
        /etc/init.d/chisel-client restart
    fi
}

install_cron_reboot() {
    write_supervisor
    cron_line="@reboot /etc/chisel-client/supervise.sh >/dev/null 2>&1"
    tmp_cron="/tmp/chisel-client.cron.$$"
    (crontab -l 2>/dev/null | grep -v '/etc/chisel-client/supervise.sh' || true; printf '%s\n' "$cron_line") > "$tmp_cron"
    crontab "$tmp_cron"
    rm -f "$tmp_cron"
    if [ "$NO_START" != "1" ]; then
        nohup "$SUPERVISOR_FILE" >/dev/null 2>&1 &
    fi
}

install_keepalive() {
    if has_cmd systemctl && [ -d /etc/systemd/system ]; then
        KEEPALIVE_METHOD="systemd"
        install_systemd
    elif [ -f /etc/openwrt_release ] || [ -x /sbin/procd ]; then
        KEEPALIVE_METHOD="openwrt-procd"
        install_openwrt_procd
    elif has_cmd rc-service && has_cmd rc-update && [ -d /etc/init.d ]; then
        KEEPALIVE_METHOD="openrc"
        install_openrc
    elif [ -d /etc/init.d ]; then
        KEEPALIVE_METHOD="sysvinit"
        install_sysvinit
    elif has_cmd crontab; then
        KEEPALIVE_METHOD="cron-reboot"
        install_cron_reboot
    else
        die "no supported keepalive method found: need systemd, OpenWrt procd, OpenRC, SysV init or crontab"
    fi
}

install_binary_now() {
    mkdir -p "$(dirname "$CHISEL_BIN")"
    if [ -s "$CHISEL_BIN" ]; then
        current_size="$(wc -c < "$CHISEL_BIN" | tr -d ' ')"
        if [ "$current_size" = "$CHISEL_ASSET_SIZE" ]; then
            chmod +x "$CHISEL_BIN"
            return 0
        fi
    fi

    tmp="${CHISEL_BIN}.download.$$"
    rm -f "$tmp"
    download_to "$CHISEL_URL" "$tmp"
    chmod +x "$tmp"
    mv -f "$tmp" "$CHISEL_BIN"
}

case "$(uname -s 2>/dev/null || true)" in
    Linux) ;;
    *) die "this installer only supports Linux targets" ;;
esac

prompt HOST "Server host" ""
prompt SERVER_PORT "Server port" ""
prompt AUTH "Auth (user:pass)" ""
prompt REVERSE_PORT "Reverse port" ""
prompt CHISEL_SCHEME "Server scheme" ""

CHISEL_FLAVOR="${CHISEL_FLAVOR:-minimal}"
case "$CHISEL_FLAVOR" in
    minimal|client-minimal)
        CHISEL_FLAVOR="minimal"
        ;;
    full|client-full)
        CHISEL_FLAVOR="full"
        ;;
    *)
        die "CHISEL_FLAVOR must be minimal or full"
        ;;
esac

CHISEL_KEEPALIVE="${CHISEL_KEEPALIVE:-25s}"

require_value "$HOST" "Server host"
require_value "$AUTH" "Auth"
require_value "$CHISEL_SCHEME" "Server scheme"
check_port "$SERVER_PORT" "Server port"

case "$REVERSE_PORT" in
    random|auto|0)
        REVERSE_PORT="$(choose_random_reverse_port)"
        info "Selected random reverse port: $REVERSE_PORT"
        ;;
esac

check_port "$REVERSE_PORT" "Reverse port"

case "$CHISEL_SCHEME" in
    http|https) ;;
    *) die "Server scheme must be http or https" ;;
esac

info "==== Chisel Linux installer (${PROJECT}) ===="
info "Fetching release metadata..."
RELEASE_JSON="$(get_latest_release_json)"
CHISEL_TAG="$(printf '%s\n' "$RELEASE_JSON" | json_tag_name)"
[ -n "$CHISEL_TAG" ] || die "could not determine release tag from GitHub"

CHISEL_VERSION_NO_V="${CHISEL_TAG#v}"
CHISEL_RELEASE_ARCH="$(detect_arch)"
CHISEL_ASSET="chisel_${CHISEL_VERSION_NO_V}_linux_${CHISEL_RELEASE_ARCH}_client-${CHISEL_FLAVOR}"
CHISEL_ASSET_SIZE="$(printf '%s\n' "$RELEASE_JSON" | json_asset_size "$CHISEL_ASSET")"
[ -n "$CHISEL_ASSET_SIZE" ] || die "release asset not found: $CHISEL_ASSET"

CHISEL_URL="${GITHUB_RELEASE_BASE}/${CHISEL_TAG}/${CHISEL_ASSET}"
BIN_DIR="$(pick_bin_dir)"
CHISEL_BIN="$(pick_bin_path "$BIN_DIR" "$CHISEL_ASSET_SIZE")"

info "Release tag:   $CHISEL_TAG"
info "Asset:         $CHISEL_ASSET"
info "Asset size:    $CHISEL_ASSET_SIZE bytes"
info "Binary path:   $CHISEL_BIN"
info "Remote:        ${CHISEL_SCHEME}://${HOST}:${SERVER_PORT}"
info "Reverse socks: R:0.0.0.0:${REVERSE_PORT}:socks"

if [ "$DRY_RUN" -eq 1 ]; then
    info "Dry run complete; no files were changed."
    exit 0
fi

need_root
write_config
write_runner
install_binary_now
KEEPALIVE_METHOD=""
install_keepalive
notify_install

info
info "Installation complete"
info "Keepalive: $KEEPALIVE_METHOD"
info "Config:    $CONFIG_FILE"
info "Runner:    $RUNNER_FILE"
info "Binary:    $CHISEL_BIN"
info
remove_installer_self
