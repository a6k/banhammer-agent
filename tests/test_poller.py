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
