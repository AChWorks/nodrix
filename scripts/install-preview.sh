#!/usr/bin/env bash
# Trusted entrypoint for the selected published Preview, not a second installer.
# Refresh this pin from the verified public release when selecting a new Preview.
set -euo pipefail

# Local route selection does not contact a public IP lookup service or send
# probes. An SSH server endpoint is useful on a multi-homed host; a route
# source is otherwise the ordinary local address, not proof of public NAT.
usable_ip() {
    local value=$1
    case "$value" in
        ''|0.0.0.0|127.*|169.254.*|::|::1|[fF][eE]80:*) return 1 ;;
    esac
    [[ $value =~ ^[0-9A-Fa-f:.]+$ && ( $value == *.* || $value == *:* ) ]]
}

discover_ip() {
    local server route candidate addr i
    local -a addresses=() fields=()
    read -r _ _ server _ <<<"${SSH_CONNECTION:-}"
    if usable_ip "$server"; then
        printf '%s\n' "$server"
        return
    fi
    if command -v ip >/dev/null; then
        for addr in '192.0.2.1' '2001:db8::1'; do
            route=$(ip -o route get "$addr" 2>/dev/null) || continue
            read -r -a fields <<<"$route"
            for ((i=0; i+1<${#fields[@]}; i++)); do
                if [[ ${fields[i]} == src ]] && usable_ip "${fields[i+1]}"; then
                    printf '%s\n' "${fields[i+1]}"
                    return
                fi
            done
        done
    fi
    if command -v hostname >/dev/null; then
        route=$(hostname -I 2>/dev/null) || route=''
        read -r -a fields <<<"$route"
        for candidate in "${fields[@]}"; do
            if usable_ip "$candidate"; then
                if [[ ${#addresses[@]} == 0 ]]; then
                    addresses+=("$candidate")
                elif [[ ${addresses[0]} != "$candidate" ]]; then
                    return 1
                fi
            fi
        done
    fi
    if [[ ${#addresses[@]} == 1 ]]; then
        printf '%s\n' "${addresses[0]}"
        return
    fi
    return 1
}

read_choice() {
    printf '%s' "$1" >&2
    IFS= read -r "$2" </dev/tty
}

read_absolute_path() {
    while true; do
        read_choice "$1" "$2" || return 1
        [[ ${!2} == /* ]] && return 0
        printf '%s\n' 'Select absolute certificate and key paths. No installation applied.' >&2
    done
}

main() {
    local version='v1.0.0-preview.5'
    local digest='276490ea08000dbb9ce7eef86516e219b1a4e9fe8dbdf310c2df118317ab47f3'
    local asset='install-controller-linux-amd64.sh'
    # This verified release supports native first-install domain ACME.
    # Keep capability selection bound to the exact published pin.
    local native_domain_setup=true
    local ip stage observed domain port origin answer method cert key
    local -a admin=()
    if [[ ${1:-} == --help ]]; then
        printf '%s\n' "NODRIX Controller Preview ($version)" \
            'Run without arguments for interactive first installation (automatic local IP discovery).' \
            'For unattended or NAT/custom endpoints, supply -ip SERVER_IP and native options.' \
            'Use -- -help for native setup options (no installation).' \
            'For Agent installation and existing deployments, see the Operations guide.'
        if [[ $native_domain_setup == true ]]; then
            printf '%s\n' 'Domain HTTPS supports automatic TLS on public port 443, an existing HTTPS ingress, or an existing certificate.'
        else
            printf '%s\n' 'An optional domain uses an existing HTTPS ingress or certificate in this published Preview.'
        fi
        return
    fi
    if [[ $(uname -s) != Linux || $(uname -m) != x86_64 ]]; then
        printf '%s\n' 'This Preview has a Linux amd64 release asset; see the release page for available platforms.' >&2
        return 1
    fi
    if [[ $# == 0 ]]; then
        while true; do
            if ! read_choice 'Dashboard domain (Enter for IP access): ' domain; then
                printf '\n%s\n' 'Interactive setup needs a terminal; use -ip SERVER_IP for unattended installation.' >&2
                return 1
            fi
            [[ -z $domain || ( $domain =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ && $domain == *.* ) ]] && break
            printf '%s\n' 'Enter a DNS hostname without https://, paths or ports.' >&2
        done
        if ip=$(discover_ip); then
            printf 'Detected local server IP: %s\n' "$ip" >&2
        else
            while true; do
                read_choice 'No unambiguous local IP found. Server IP: ' ip || return 1
                usable_ip "$ip" && break
                printf '%s\n' 'Select the actual server IP or use explicit native options.' >&2
            done
        fi
        set -- -ip "$ip"
        if [[ -n $domain ]]; then
            while true; do
                read_choice 'Public HTTPS port [443]: ' port || return 1
                port=${port:-443}
                if [[ $port =~ ^[0-9]{1,5}$ ]] && ((10#$port >= 1 && 10#$port <= 65535)); then
                    break
                fi
                printf '%s\n' 'Select a valid TCP port.' >&2
            done
            port=$((10#$port))
            origin="https://$domain"
            if [[ $port != 443 ]]; then origin="$origin:$port"; fi
            printf '\nSelected dashboard URL: %s\n' "$origin" >&2
            printf '%s\n' 'Choose how HTTPS is provided:' >&2
            if [[ $native_domain_setup == true && $port == 443 ]]; then
                printf '%s\n' '  1. Automatic TLS (recommended): NODRIX obtains a certificate; DNS and public TCP 443 must reach this server.' >&2
            else
                printf '%s\n' '  Automatic TLS is unavailable for the selected release/public port. Use public 443 with a supported release, or choose an existing certificate/ingress.' >&2
            fi
            printf '%s\n' \
                '  2. Existing HTTPS ingress: an already configured same-host reverse proxy handles public TLS.' \
                '  3. Existing certificate: NODRIX serves HTTPS directly using your certificate and key.' >&2
            while true; do
                if [[ $native_domain_setup == true && $port == 443 ]]; then
                    read_choice 'HTTPS method [1]: ' method || return 1
                    method=${method:-1}
                else
                    read_choice 'HTTPS method [2/3]: ' method || return 1
                fi
                case "$method" in
                    1)
                        [[ $native_domain_setup == true && $port == 443 ]] && break
                        printf '%s\n' 'Automatic TLS requires public TCP 443 and a supporting release. No installation applied.' >&2
                        ;;
                    2|3) break ;;
                    *) printf '%s\n' 'Select a listed HTTPS method. No installation applied.' >&2 ;;
                esac
            done
            case "$method" in
                1)
                    printf '%s\n' 'Certificate authority terms: https://letsencrypt.org/repository/' >&2
                    read_choice 'Accept CA terms for automatic TLS? [y/N]: ' answer || return 1
                    if [[ $answer != [yY] && $answer != [yY][eE][sS] ]]; then
                        printf '%s\n' 'Automatic TLS not selected. Run without a domain or use an existing HTTPS ingress/certificate.' >&2
                        return 1
                    fi
                    set -- "$@" -acme-domain "$domain" -accept-acme-terms
                    ;;
                2)
                    printf '%s\n' 'Existing ingress backend: http://127.0.0.1:7788' \
                        'NODRIX does not configure that proxy or establish public HTTPS readiness.' >&2
                    set -- "$@" -panel-url "$origin" -panel-listen 127.0.0.1:7788
                    ;;
                3)
                    printf '%s\n' 'The certificate and private key must already be readable by the dedicated Controller service account.' >&2
                    read_absolute_path 'Certificate (absolute file path): ' cert || return 1
                    read_absolute_path 'Private key (absolute file path): ' key || return 1
                    set -- "$@" -panel-url "$origin" -panel-listen ":$port" -panel-cert "$cert" -panel-key "$key"
                    ;;
            esac
        fi
    fi
    # Native help can be inspected without administrator privileges.
    if [[ $# != 2 || $1 != -- || $2 != -help ]]; then
        if [[ $(id -u) != 0 ]]; then
            command -v sudo >/dev/null || {
                printf '%s\n' 'Run as a local administrator (root or sudo).' >&2
                return 1
            }
            admin=(sudo)
        fi
    fi
    for tool in curl sha256sum mktemp; do
        command -v "$tool" >/dev/null || {
            printf 'Required local tool unavailable: %s\n' "$tool" >&2
            return 1
        }
    done
    umask 077
    stage=$(mktemp -d "${TMPDIR:-/tmp}/nodrix-preview.XXXXXXXXXX")
    # The subshell owns precisely this temporary file and directory.
    (
        # Invoked by the EXIT trap in this invocation-owned subshell.
        # shellcheck disable=SC2329
        cleanup() {
            local rc=$?
            trap - EXIT
            if ! rm -f -- "$stage/$asset" || ! rmdir -- "$stage"; then
                printf 'NODRIX installer: scratch cleanup incomplete: %s\n' "$stage" >&2
            fi
            exit "$rc"
        }
        trap cleanup EXIT
        trap 'exit 129' HUP
        trap 'exit 130' INT
        trap 'exit 143' TERM
        printf 'Preparing NODRIX Controller %s...\n' "$version" >&2
        curl --disable --globoff --proto '=https' --proto-redir '=https' \
            --location --fail --silent --show-error \
            --output "$stage/$asset" -- \
            "https://github.com/AChWorks/nodrix/releases/download/$version/$asset"
        observed=$(sha256sum <"$stage/$asset")
        if [[ ${observed%% *} != "$digest" ]]; then
            printf '%s\n' 'Selected release launcher SHA-256 differs from the accepted Preview.' >&2
            exit 1
        fi
        # Preserve native options, output and failure status. The verified
        # launcher acquires/verifies the binary and owns actual local setup.
        "${admin[@]}" sh "$stage/$asset" "$@"
    )
}

# With curl | bash the entire function must arrive before it is invoked.
main "$@"
