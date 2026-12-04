from banhammer.poller import parse_status_output, parse_jail_status_output


def test_parse_status_output():
    output = """Status
|- Number of jail:\t3
`- Jail list:\tsshd, postfix, dovecot"""
    jails = parse_status_output(output)
    assert jails == ["sshd", "postfix", "dovecot"]


def test_parse_status_output_single_jail():
    output = """Status
|- Number of jail:\t1
`- Jail list:\tsshd"""
    jails = parse_status_output(output)
    assert jails == ["sshd"]


def test_parse_jail_status_output():
    output = """Status for the jail: sshd
|- Filter
|  |- Currently failed:\t5
|  |- Total failed:\t234
|  `- File list:\t/var/log/auth.log
`- Actions
   |- Currently banned:\t3
   |- Total banned:\t127
   `- Banned IP list:\t1.2.3.4 5.6.7.8 9.10.11.12"""
    result = parse_jail_status_output(output)
    assert result["active_bans"] == 3
    assert result["total_bans"] == 127
    assert result["banned_ips"] == ["1.2.3.4", "5.6.7.8", "9.10.11.12"]


def test_parse_jail_status_output_no_bans():
    output = """Status for the jail: sshd
|- Filter
|  |- Currently failed:\t0
|  |- Total failed:\t10
|  `- File list:\t/var/log/auth.log
`- Actions
   |- Currently banned:\t0
   |- Total banned:\t0
   `- Banned IP list:\t"""
    result = parse_jail_status_output(output)
    assert result["active_bans"] == 0
    assert result["total_bans"] == 0
    assert result["banned_ips"] == []


def test_poll_without_details_makes_no_per_ip_lookups():
    from unittest.mock import patch
    from banhammer.poller import Poller

    status = "Status\n`- Jail list:\tsshd"
    jail = ("Status for the jail: sshd\n`- Actions\n   |- Currently banned:\t2\n"
            "   |- Total banned:\t2\n   `- Banned IP list:\t1.2.3.4 5.6.7.8")
    poller = Poller("/usr/bin/fail2ban-client")
    with patch.object(poller, "_run", side_effect=[status, jail]) as run, \
         patch.object(poller, "lookup_ip") as lookup:
        data = poller.poll(with_details=False)
    assert data["sshd"]["banned_ips"] == ["1.2.3.4", "5.6.7.8"]
    assert data["sshd"]["ip_details"] == {}
    assert lookup.call_count == 0
    assert run.call_count == 2


def test_jail_names_with_trailing_newline_are_rejected():
    assert parse_status_output("`- Jail list:\tsshd, bad\n") == ["sshd", "bad"]
    from banhammer.poller import JAIL_RE
    assert JAIL_RE.fullmatch("sshd\n") is None


# --- Ein scheiterndes Jail darf die anderen nicht verdecken (0.4.2) ---

import logging
import subprocess

import pytest


def _jail_out(active, total, ips=""):
    return (f"Status for the jail: x\n`- Actions\n   |- Currently banned:\t{active}\n"
            f"   |- Total banned:\t{total}\n   `- Banned IP list:\t{ips}")


def _poller_with(answers):
    """Poller whose _run answers from *answers*: dict mapping the argument tuple to a
    string or to an exception."""
    from banhammer.poller import Poller

    poller = Poller("/usr/bin/fail2ban-client")

    def fake_run(*args):
        value = answers[args]
        if isinstance(value, Exception):
            raise value
        return value

    poller._run = fake_run
    return poller


def test_poll_leaves_out_a_failing_jail_and_keeps_the_others():
    failure = subprocess.CalledProcessError(255, "fail2ban-client")
    poller = _poller_with({
        ("status",): "Status\n`- Jail list:\tsshd, postfix, dovecot",
        ("status", "sshd"): _jail_out(2, 770, "1.2.3.4 5.6.7.8"),
        ("status", "postfix"): failure,
        ("status", "dovecot"): _jail_out(0, 0),
    })
    result = poller.poll(with_details=False)
    assert sorted(result) == ["dovecot", "sshd"]
    assert result["sshd"]["active_bans"] == 2


def test_poll_fails_when_every_jail_fails():
    failure = subprocess.CalledProcessError(255, "fail2ban-client")
    poller = _poller_with({
        ("status",): "Status\n`- Jail list:\tsshd, postfix",
        ("status", "sshd"): failure,
        ("status", "postfix"): failure,
    })
    with pytest.raises(RuntimeError):
        poller.poll(with_details=False)


def test_poll_with_no_jails_is_not_a_failure():
    poller = _poller_with({("status",): "Status\n`- Jail list:\t"})
    assert poller.poll(with_details=False) == {}


def test_failing_jail_is_logged_when_it_starts_and_when_it_ends(caplog):
    failure = subprocess.CalledProcessError(255, "fail2ban-client")
    answers = {
        ("status",): "Status\n`- Jail list:\tsshd, postfix",
        ("status", "sshd"): _jail_out(0, 0),
        ("status", "postfix"): failure,
    }
    poller = _poller_with(answers)
    with caplog.at_level(logging.INFO, logger="banhammer.poller"):
        poller.poll(with_details=False)
        poller.poll(with_details=False)
        poller.poll(with_details=False)
        assert [r.levelno for r in caplog.records] == [logging.WARNING]
        assert "postfix" in caplog.records[0].getMessage()
        answers[("status", "postfix")] = _jail_out(0, 5)
        poller.poll(with_details=False)
    assert [r.levelno for r in caplog.records] == [logging.WARNING, logging.INFO]


# --- Whitelist in fail2ban erneut setzen (0.4.2) ---

def test_apply_whitelist_sets_every_ip_in_every_jail():
    from unittest.mock import patch
    from banhammer.poller import Poller

    poller = Poller("/usr/bin/fail2ban-client")
    calls = []
    with patch.object(poller, "get_jail_list", return_value=["sshd", "postfix"]), \
         patch.object(poller, "_run", side_effect=lambda *a: calls.append(a) or ""):
        done, failed = poller.apply_whitelist(["203.0.113.9", "2001:db8::1"])
    assert (done, failed) == (4, 0)
    assert calls == [
        ("set", "sshd", "addignoreip", "203.0.113.9"),
        ("set", "sshd", "addignoreip", "2001:db8::1"),
        ("set", "postfix", "addignoreip", "203.0.113.9"),
        ("set", "postfix", "addignoreip", "2001:db8::1"),
    ]


def test_apply_whitelist_counts_failures_and_goes_on():
    from unittest.mock import patch
    from banhammer.poller import Poller

    poller = Poller("/usr/bin/fail2ban-client")

    def run(*args):
        if args[1] == "postfix":
            raise subprocess.CalledProcessError(255, "x")
        return ""

    with patch.object(poller, "get_jail_list", return_value=["sshd", "postfix", "dovecot"]), \
         patch.object(poller, "_run", side_effect=run):
        assert poller.apply_whitelist(["203.0.113.9"]) == (2, 1)


def test_apply_whitelist_skips_values_that_are_not_ip_addresses():
    from unittest.mock import patch
    from banhammer.poller import Poller

    poller = Poller("/usr/bin/fail2ban-client")
    with patch.object(poller, "get_jail_list", return_value=["sshd"]) as jails, \
         patch.object(poller, "_run", return_value="") as run:
        assert poller.apply_whitelist(["not-an-ip", "1.2.3.4 actionban x", ""]) == (0, 0)
    jails.assert_not_called()
    run.assert_not_called()


def test_apply_whitelist_skips_an_ip_that_left_the_whitelist_meanwhile():
    from unittest.mock import patch
    from banhammer.poller import Poller

    poller = Poller("/usr/bin/fail2ban-client")
    still = {"203.0.113.9": True, "198.51.100.4": True}
    calls = []

    def run(*args):
        calls.append(args)
        still["198.51.100.4"] = False  # removed through the API after the first call
        return ""

    with patch.object(poller, "get_jail_list", return_value=["sshd", "postfix"]), \
         patch.object(poller, "_run", side_effect=run):
        poller.apply_whitelist(["203.0.113.9", "198.51.100.4"], is_listed=lambda ip: still[ip])
    assert ("set", "sshd", "addignoreip", "203.0.113.9") in calls
    assert not any(c[3] == "198.51.100.4" for c in calls)


def test_apply_whitelist_holds_the_lock_while_it_calls_fail2ban():
    from unittest.mock import patch
    from banhammer.poller import Poller

    poller = Poller("/usr/bin/fail2ban-client")
    held = []
    with patch.object(poller, "get_jail_list", return_value=["sshd"]), \
         patch.object(poller, "_run", side_effect=lambda *a: held.append(poller.ignore_lock.locked()) or ""):
        poller.apply_whitelist(["203.0.113.9"])
    assert held == [True]
    assert not poller.ignore_lock.locked()
