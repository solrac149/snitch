"""Offline regression tests; never invoke curl or Little Snitch."""
import subprocess
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().with_name('ms-mol-kill.sh')
SOURCE = SCRIPT.read_text().split('log "MS/Molina kill-switch daemon started"')[0]
SOURCE = SOURCE.replace('/usr/bin/curl', 'mock_curl')
MOCKS = '''
LS=mock_ls
mock_actual=on
writes=0
read_failure=0
write_failure=0
ignore_write=0
mock_ls() {
    if (( $# == 1 )); then
        (( read_failure )) && return 1
        case "$mock_actual" in
            on) print -r -- "$BLOCKLIST (enabled)" ;;
            off) print -r -- "$BLOCKLIST (disabled)" ;;
            missing) print 'Other group (enabled)' ;;
            duplicate) print -r -- "$BLOCKLIST (enabled)" "$BLOCKLIST (disabled)" ;;
        esac
    else
        (( writes++ ))
        (( write_failure )) && return 1
        if (( ! ignore_write )); then
            [[ "$2" == --enable ]] && mock_actual=on || mock_actual=off
        fi
    fi
    return 0
}
mock_curl() { print -rn -- "$response"; return ${curl_rc:-0}; }
'''

class KillSwitchTests(unittest.TestCase):
    def run_case(self, body):
        result = subprocess.run(['/bin/zsh', '-f'], input=SOURCE+MOCKS+body,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        return result

    def test_loop_policies(self):
        loop = SCRIPT.read_text().split('log "MS/Molina kill-switch daemon started"')[1]
        cases = [
            ('LAST_STATE=""; mock_actual=off; get_public_ip() { return 1; };', 1, 'on'),
            ('LAST_STATE=off; mock_actual=off; get_public_ip() { return 1; };', 6, 'on'),
            ('LAST_STATE=off; mock_actual=on; get_public_ip() { return 1; };', 1, 'on'),
            ('get_public_ip() { print 1.2.3.4; };', 1, 'on'),
            ('get_public_ip() { print 20.186.89.206; };', 1, 'off'),
        ]
        for setup, count, expected in cases:
            with self.subTest(setup=setup):
                stop = f'''ticks=0; sleep() {{ (( ticks++ )); if (( ticks >= {count} )); then
                    [[ $mock_actual == {expected} ]] && exit 0; exit 1; fi; }}
                '''
                self.run_case(setup + stop + loop)

    def test_stale_off_cache(self):
        self.run_case('LAST_STATE=off; set_state off; [[ $mock_actual == off && $writes == 1 ]]')

    def test_stale_on_cache(self):
        self.run_case('LAST_STATE=on; mock_actual=off; set_state on; [[ $mock_actual == on && $writes == 1 ]]')

    def test_already_correct(self):
        self.run_case('set_state on; [[ $LAST_STATE == on && $writes == 0 ]]')

    def test_unknown_state_never_disables(self):
        self.run_case('read_failure=1; set_state off; [[ $? != 0 && $mock_actual == on && -z $LAST_STATE ]]')

    def test_failed_write_not_cached(self):
        self.run_case('write_failure=1; LAST_STATE=off; set_state off; [[ $? != 0 && -z $LAST_STATE ]]')

    def test_noop_write_not_accepted(self):
        self.run_case('ignore_write=1; set_state off; [[ $? != 0 && -z $LAST_STATE && $writes == 2 ]]')

    def test_missing_and_duplicate_groups(self):
        self.run_case('mock_actual=missing; get_state && exit 1; mock_actual=duplicate; get_state && exit 1; exit 0')

    def test_valid_ip_stdout(self):
        self.run_case('response=$\' 20.186.89.206\\n\'; ip=$(query_ipify); [[ $ip == 20.186.89.206 ]]')

    def test_failed_curl_with_valid_body_rejected(self):
        r = self.run_case('response=20.186.89.206; curl_rc=28; ip=$(query_ipify); [[ $? != 0 && -z $ip ]]')
        self.assertIn('curl exit 28', r.stderr)

    def test_invalid_ips(self):
        self.run_case('for response in 256.1.1.1 "20.186. 89.206" "<html>error</html>" ""; do query_ipify && exit 1; done; exit 0')

    def test_fallback(self):
        self.run_case('query_ipify() { return 1; }; query_aws() { print 20.186.89.206; }; ip=$(get_public_ip); [[ $ip == 20.186.89.206 ]]')

if __name__ == '__main__':
    unittest.main()
