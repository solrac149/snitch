#!/bin/zsh

LS="/Applications/Little Snitch.app/Contents/Components/littlesnitch"
BLOCKLIST="MS + Mol Kill Switch"
APPROVED_IP="20.186.89.206"

CHECK_INTERVAL=5
MAX_FAILURES=6

LAST_STATE=""
FAILURES=0

log() {
    echo "$(date '+%Y-%m-%d %H:%M:%S') $*"
}

is_valid_ipv4() {
    local ip="$1"

    [[ "$ip" =~ '^([0-9]{1,3}\.){3}[0-9]{1,3}$' ]] || return 1

    local a b c d
    IFS='.' read -r a b c d <<< "$ip"

    (( a >= 0 && a <= 255 )) &&
    (( b >= 0 && b <= 255 )) &&
    (( c >= 0 && c <= 255 )) &&
    (( d >= 0 && d <= 255 ))
}

query_ipify() {
    local ip

    ip=$(
        /usr/bin/curl -4 -fsS \
            --connect-timeout 2 \
            --max-time 4 \
            https://api.ipify.org 2>/dev/null
    )

    if is_valid_ipv4 "$ip"; then
        echo "$ip"
        return 0
    fi

    return 1
}

query_aws() {
    local ip

    ip=$(
        /usr/bin/curl -4 -fsS \
            --connect-timeout 2 \
            --max-time 4 \
            https://checkip.amazonaws.com 2>/dev/null
    )

    # Remove newline/whitespace returned by AWS.
    ip="${ip//[[:space:]]/}"

    if is_valid_ipv4 "$ip"; then
        echo "$ip"
        return 0
    fi

    return 1
}

get_public_ip() {
    local ip

    # Primary provider.
    if ip=$(query_ipify); then
        echo "$ip"
        return 0
    fi

    # Never send diagnostic text to stdout because stdout
    # is captured into CURRENT_IP.
    log "ipify unavailable; trying AWS" >&2

    # Independent fallback provider.
    if ip=$(query_aws); then
        echo "$ip"
        return 0
    fi

    return 1
}

set_state() {
    local NEW_STATE="$1"

    # Do nothing if Little Snitch is already in the desired state.
    if [[ "$NEW_STATE" == "$LAST_STATE" ]]; then
        return 0
    fi

    if [[ "$NEW_STATE" == "on" ]]; then

        if "$LS" rulegroup --enable "$BLOCKLIST"; then
            LAST_STATE="on"
            log "Kill switch ENABLED"
            return 0
        else
            log "ERROR: Failed to ENABLE kill switch"
            return 1
        fi

    else

        if "$LS" rulegroup --disable "$BLOCKLIST"; then
            LAST_STATE="off"
            log "Kill switch DISABLED"
            return 0
        else
            log "ERROR: Failed to DISABLE kill switch"
            return 1
        fi

    fi
}

log "MS/Molina kill-switch daemon started"

while true; do

    CURRENT_IP=$(get_public_ip)

    if [[ -n "$CURRENT_IP" ]]; then

        # We successfully determined the public IP.
        if (( FAILURES > 0 )); then
            log "Public IP checks recovered"
        fi

        FAILURES=0

        if [[ "$CURRENT_IP" == "$APPROVED_IP" ]]; then

            # Approved Tailscale exit IP.
            set_state "off"

        else

            # Valid but unapproved public IP.
            # Only log this when we're actually transitioning
            # into the blocked state.
            if [[ "$LAST_STATE" != "on" ]]; then
                log "Unapproved public IP detected: $CURRENT_IP"
            fi

            set_state "on"

        fi

    else

        # BOTH IP services failed.
        (( FAILURES++ ))

        log "Unable to determine public IP ($FAILURES/$MAX_FAILURES)"

        if [[ -z "$LAST_STATE" ]]; then

            # At startup we don't yet know our network state.
            # Fail closed immediately.
            log "No known initial network state; failing closed"
            set_state "on"

        elif (( FAILURES >= MAX_FAILURES )); then

            # Tolerate brief lookup failures, but after approximately
            # 30 seconds of uncertainty, fail closed.
            if [[ "$LAST_STATE" != "on" ]]; then
                log "Public IP unavailable for approximately $(( FAILURES * CHECK_INTERVAL )) seconds; failing closed"
            fi

            set_state "on"

        fi

    fi

    sleep "$CHECK_INTERVAL"

done
