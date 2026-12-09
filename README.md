# snitch
Little Snitch rules

## Kill-switch daemon

`ms-mol-kill.sh` checks the public IPv4 address using ipify with AWS as a
fallback. It disables `MS + Mol Kill Switch` only after an approved-IP lookup
and a successful rule-group state read. Other IPs enable the group.

The daemon reads the actual rule-group state on each cycle and verifies changes
with a second read. Missing, ambiguous, or unreadable group state triggers an
attempt to enable protection. Failed or unverifiable changes are logged and
retried; the script cannot guarantee protection if Little Snitch rejects them.

Lookup errors include curl diagnostics on stderr. At startup an unavailable IP
fails closed; after a successful lookup, the existing six-failure grace period
remains. An already-enabled group is never disabled during that grace period.
Lookup timeouts add to the five-second polling interval.

The parser expects the CLI format `Group name (enabled)` or
`Group name (disabled)`, observed in Little Snitch 7 troubleshooting output.

## Offline checks

```sh
/bin/zsh -n ms-mol-kill.sh
python3 test_killswitch.py
```

Tests mock both the network and Little Snitch; they do not change firewall rules.
Live state verification requires administrator access. Repository changes do not
update `/usr/local/sbin/ms-killswitch.sh` or restart its LaunchDaemon; installation
and a controlled daemon restart are separate steps.
