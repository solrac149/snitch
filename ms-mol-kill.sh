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

query_ip() {
    setopt localoptions extendedglob
    local provider="$1" url="$2" ip rc

    ip=$(/usr/bin/curl -4 -fsS --connect-timeout 2 --max-time 4 "$url")
    rc=$?
    if (( rc != 0 )); then
        log "$provider lookup failed (curl exit $rc)" >&2
        return 1
    fi

    # Command substitution removes trailing newlines; trim outer whitespace only.
    ip="${ip##[[:space:]]#}"
    ip="${ip%%[[:space:]]#}"
    if is_valid_ipv4 "$ip"; then
        print -r -- "$ip"
        return 0
    fi
    log "$provider returned an invalid IPv4 response" >&2
    return 1
}

query_ipify() {
    query_ip ipify https://api.ipify.org
}

query_aws() {
    query_ip AWS https://checkip.amazonaws.com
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

get_state() {
    local listing line state="" matches=0
    if ! listing=$("$LS" rulegroup); then
        log "ERROR: Cannot read Little Snitch rule groups" >&2
        return 1
    fi
    # Exact names only: reject missing, ambiguous, or unknown output.
    for line in "${(@f)listing}"; do
        case "$line" in
            "$BLOCKLIST (enabled)") state=on; (( matches++ )) ;;
            "$BLOCKLIST (disabled)") state=off; (( matches++ )) ;;
        esac
    done
    if (( matches != 1 )); then
        log "ERROR: Cannot determine unique state for $BLOCKLIST" >&2
        return 1
    fi
    print -r -- "$state"
}

set_state() {
    local desired="$1" actual option
    [[ "$desired" == on || "$desired" == off ]] || return 1

    if ! actual=$(get_state); then
        # Never disable protection when its state cannot be inspected.
        desired=on
    fi
    if [[ "$actual" != "$desired" ]]; then
        option=--enable
        [[ "$desired" == off ]] && option=--disable
        if ! "$LS" rulegroup "$option" "$BLOCKLIST"; then
            LAST_STATE=""
            log "ERROR: Failed to set kill switch $desired" >&2
            return 1
        fi
        if ! actual=$(get_state) || [[ "$actual" != "$desired" ]]; then
            LAST_STATE=""
            log "ERROR: Kill switch $desired could not be verified; requesting protection" >&2
            "$LS" rulegroup --enable "$BLOCKLIST" || \
                log "ERROR: Failed to request fail-closed protection" >&2
            return 1
        fi
    fi
    if [[ "$LAST_STATE" != "$actual" ]]; then
        log "Kill switch verified $actual"
    fi
    LAST_STATE="$actual"
}

log "MS/Molina kill-switch daemon started"

while true; do

    if CURRENT_IP=$(get_public_ip); then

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

            # Tolerate brief lookup failures, then fail closed.
            # Lookup timeouts add to the polling interval.
            if [[ "$LAST_STATE" != "on" ]]; then
                log "Public IP unavailable for $FAILURES consecutive checks; failing closed"
            fi

            set_state "on"

        else

            # Preserve protection during the grace period. Never turn an
            # enabled group off without a fresh approved-IP result.
            if [[ "$LAST_STATE" == on ]]; then
                set_state on
            elif ! OBSERVED_STATE=$(get_state) || [[ "$OBSERVED_STATE" != off ]]; then
                set_state on
            fi

        fi

    fi

    sleep "$CHECK_INTERVAL"

done
