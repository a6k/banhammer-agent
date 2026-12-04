"""The wrapper is the security boundary between the agent and root, so it is tested hard."""
import importlib.machinery
import importlib.util
from pathlib import Path

import pytest

_PATH = Path(__file__).resolve().parent.parent / "scripts" / "banhammer-f2b"
_loader = importlib.machinery.SourceFileLoader("banhammer_f2b", str(_PATH))
_spec = importlib.util.spec_from_loader("banhammer_f2b", _loader)
wrapper = importlib.util.module_from_spec(_spec)
_loader.exec_module(wrapper)


@pytest.mark.parametrize("argv", [
    ["status"],
    ["status", "sshd"],
    ["status", "postfix-submission-spam"],
    ["get", "sshd", "logpath"],
    ["get", "sshd", "journalmatch"],
    ["set", "sshd", "unbanip", "203.0.113.7"],
    ["set", "sshd", "unbanip", "2001:db8::1"],
    ["set", "sshd", "unbanip", "2001:DB8::1"],          # upper case, as a person types it
    ["set", "sshd", "unbanip", "::ffff:192.0.2.1"],      # IPv4-mapped
    ["set", "recidive", "addignoreip", "198.51.100.1"],
    ["set", "recidive", "delignoreip", "198.51.100.1"],
])
def test_the_calls_the_agent_makes_are_allowed(argv):
    assert wrapper.allowed(argv)


@pytest.mark.parametrize("argv", [
    [],
    ["status", "sshd", "extra"],
    ["reload"],
    ["stop"],
    ["restart"],
    ["start"],
    ["-x"],
    ["--version"],
    # the case the sudoers wildcard "set * unbanip *" lets through
    ["set", "sshd", "action", "x", "actionban", "touch /tmp/pwned", "unbanip", "1.2.3.4"],
    ["set", "sshd", "addaction", "evil"],
    ["set", "sshd", "unbanip", "1.2.3.4", "5.6.7.8"],
    ["set", "sshd", "unbanip"],
    ["set", "sshd", "unbanip", "1.2.3.4; id"],
    ["set", "sshd", "unbanip", "1.2.3.0/24"],
    ["set", "sshd", "unbanip", "not-an-ip"],
    ["set", "sshd", "unbanip", "fe80::1%eth0"],          # scope id, parsed differently
    ["set", "sshd", "unbanip", "fe80::1%25"],
    ["set", "sshd", "addignoreip", "::1%lo"],
    ["set", "sshd", "unbanip", "1.2.3.4%"],
    ["set", "sshd", "unbanip", " 1.2.3.4"],
    ["set", "sshd", "unbanip", "1.2.3.4 "],
    ["set", "sshd", "unbanip", "1.2.3.4\n"],
    ["set", "sshd", "unbanip", "0x7f.0.0.1"],
    ["set", "sshd", "unbanip", "2130706433"],            # integer form
    ["set", "sshd", "unbanip", "example.org"],
    ["set", "sshd", "unbanip", ""],
    ["set", "sshd", "bantime", "10"],
    ["set", "sshd", "banip", "1.2.3.4"],
    ["get", "sshd", "logpath", "extra"],
    ["get", "sshd", "action", "x", "actionban"],
    ["get", "sshd", "bantime"],
    ["get", "sshd"],
    # option-like and odd jail names
    ["status", "-h"],
    ["status", "--help"],
    ["status", "-c"],
    ["set", "-c", "unbanip", "1.2.3.4"],
    ["get", "-s", "logpath"],
    ["status", ""],
    ["status", "sshd\n"],
    ["status", "ssh d"],
    ["status", "ssh;id"],
    ["status", "../etc"],
    ["status", "a" * 65],
    ["status", "ｓｓｈｄ"],      # full-width letters
    ["set", "sshd", "unbanip", "١٢٣.٤.٥.٦"],   # Arabic-Indic digits
])
def test_everything_else_is_refused(argv):
    assert not wrapper.allowed(argv)


def test_the_placeholder_is_replaced_by_the_installer_not_left_in_use():
    # The repository copy must still carry the placeholder, install.sh substitutes it.
    assert wrapper.FAIL2BAN_CLIENT == "@FAIL2BAN_CLIENT@"
