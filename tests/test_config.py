import textwrap

import pytest

from banhammer.config import load_config


def test_load_config_with_api_section(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text(textwrap.dedent("""\
        [api]
        bind = "127.0.0.1"
        port = 8443
        api_key = "bh_testapikey1234567890abcdef1234"

        [agent]
        server_id = "test-server"
        poll_interval = 30

        [fail2ban]
        log_path = "/var/log/fail2ban.log"
        client_path = "/usr/bin/fail2ban-client"

        [storage]
        db_path = "/var/lib/banhammer/banhammer.db"
        retention_days = 90
    """))
    config = load_config(str(config_file))
    assert config["api"]["bind"] == "127.0.0.1"
    assert config["api"]["port"] == 8443
    assert config["api"]["api_key"] == "bh_testapikey1234567890abcdef1234"
    assert config["agent"]["server_id"] == "test-server"
    assert config["agent"]["poll_interval"] == 30


def test_load_config_defaults(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text(textwrap.dedent("""\
        [api]
        api_key = "bh_testapikey1234567890abcdef1234"
    """))
    config = load_config(str(config_file))
    assert config["api"]["bind"] == "127.0.0.1"
    assert config["api"]["port"] == 8443
    assert config["agent"]["poll_interval"] == 60
    assert config["fail2ban"]["log_path"] == "/var/log/fail2ban.log"
    assert config["fail2ban"]["client_path"] == "/usr/bin/fail2ban-client"
    assert config["storage"]["db_path"] == "/var/lib/banhammer/banhammer.db"
    assert config["storage"]["retention_days"] == 90


def test_load_config_env_var_overrides_api_key(tmp_path, monkeypatch):
    config_file = tmp_path / "config.toml"
    config_file.write_text(textwrap.dedent("""\
        [api]
        api_key = "bh_from_file_1234567890abcdef1234"
    """))
    monkeypatch.setenv("BANHAMMER_API_KEY", "bh_from_env_1234567890abcdef1234")
    config = load_config(str(config_file))
    assert config["api"]["api_key"] == "bh_from_env_1234567890abcdef1234"


def test_load_config_server_id_defaults_to_hostname(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text(textwrap.dedent("""\
        [api]
        api_key = "bh_testapikey1234567890abcdef1234"
    """))
    config = load_config(str(config_file))
    import socket
    assert config["agent"]["server_id"] == socket.gethostname()


def test_load_config_missing_api_key_raises(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text(textwrap.dedent("""\
        [api]
        bind = "127.0.0.1"
    """))
    with pytest.raises(ValueError, match="api.api_key"):
        load_config(str(config_file))


def test_load_config_tls_required_when_bind_all(tmp_path):
    """If bind=0.0.0.0 and no TLS, config loading must raise."""
    config_file = tmp_path / "config.toml"
    config_file.write_text(textwrap.dedent("""\
        [api]
        bind = "0.0.0.0"
        api_key = "bh_testapikey1234567890abcdef1234"
    """))
    with pytest.raises(ValueError, match="TLS is required"):
        load_config(str(config_file))


def test_load_config_tls_with_bind_all_ok(tmp_path):
    """If bind=0.0.0.0 with TLS cert+key, config loading succeeds."""
    cert = tmp_path / "cert.pem"
    key = tmp_path / "key.pem"
    cert.write_text("cert")
    key.write_text("key")
    config_file = tmp_path / "config.toml"
    config_file.write_text(textwrap.dedent(f"""\
        [api]
        bind = "0.0.0.0"
        api_key = "bh_testapikey1234567890abcdef1234"
        tls_cert = "{cert}"
        tls_key = "{key}"
    """))
    config = load_config(str(config_file))
    assert config["api"]["bind"] == "0.0.0.0"
    assert config["api"]["tls_cert"] == str(cert)


def test_old_backend_section_ignored_with_warning(tmp_path, caplog):
    """Old [backend] section is ignored with a warning."""
    config_file = tmp_path / "config.toml"
    config_file.write_text(textwrap.dedent("""\
        [backend]
        url = "https://old.example.com"
        api_key = "bh_old_key"

        [api]
        api_key = "bh_testapikey1234567890abcdef1234"
    """))
    import logging
    with caplog.at_level(logging.WARNING):
        config = load_config(str(config_file))
    assert "backend" in caplog.text.lower() or "ignored" in caplog.text.lower()
    assert config["api"]["api_key"] == "bh_testapikey1234567890abcdef1234"


# --- Rechte der Konfigurationsdatei ---

import os
import stat as _stat
from types import SimpleNamespace

from banhammer.config import config_permission_problem


def _st(mode, gid=None):
    return SimpleNamespace(st_mode=_stat.S_IFREG | mode, st_gid=os.getegid() if gid is None else gid)


def test_private_file_is_fine():
    assert config_permission_problem(_st(0o600)) is None


def test_group_readable_by_the_process_group_is_fine():
    assert config_permission_problem(_st(0o640)) is None


@pytest.mark.parametrize("mode", [0o644, 0o604, 0o606, 0o666, 0o755])
def test_reachable_by_others_is_flagged(mode):
    assert "others" in config_permission_problem(_st(mode))


def test_writable_by_group_is_flagged():
    assert "writable by its group" in config_permission_problem(_st(0o660))


@pytest.mark.skipif(os.geteuid() == 0, reason="root skips the group test")
def test_readable_by_a_foreign_group_is_flagged():
    foreign = os.getegid() + 12345
    assert "group other than" in config_permission_problem(_st(0o640, gid=foreign))


def test_load_config_rejects_string_instead_of_bool(tmp_path):
    # use_sudo = "false" is a non-empty string and would count as true.
    for section, key in (("fail2ban", "use_sudo"), ("geo", "allow_http_fallback")):
        config_file = tmp_path / "config.toml"
        config_file.write_text(textwrap.dedent(f"""\
            [api]
            api_key = "bh_testapikey1234567890abcdef1234"
            [{section}]
            {key} = "false"
        """))
        with pytest.raises(ValueError, match=key):
            load_config(str(config_file))


def test_load_config_accepts_real_bools(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text(textwrap.dedent("""\
        [api]
        api_key = "bh_testapikey1234567890abcdef1234"
        [fail2ban]
        use_sudo = true
        [geo]
        allow_http_fallback = false
    """))
    config = load_config(str(config_file))
    assert config["fail2ban"]["use_sudo"] is True


def test_load_config_path_prefix_rejects_trailing_newline(tmp_path):
    config_file = tmp_path / "config.toml"
    config_file.write_text(
        '[api]\napi_key = "bh_testapikey1234567890abcdef1234"\npath_prefix = "/abc123\\n"\n'
    )
    with pytest.raises(ValueError, match="path_prefix"):
        load_config(str(config_file))


# --- whitelist_sync_interval (0.4.2) ---

def _write_cfg(tmp_path, extra=""):
    p = tmp_path / "config.toml"
    p.write_text('[api]\napi_key = "bh_testapikey1234567890abcdef1234"\n[agent]\n' + extra)
    p.chmod(0o600)
    return p


@pytest.mark.parametrize("value", ["59", "0", '"600"', "true", "10.5"])
def test_whitelist_sync_interval_must_be_an_integer_of_at_least_60(tmp_path, value):
    from banhammer.config import load_config
    with pytest.raises(ValueError, match="whitelist_sync_interval"):
        load_config(str(_write_cfg(tmp_path, f"whitelist_sync_interval = {value}\n")))


def test_whitelist_sync_interval_defaults_to_ten_minutes(tmp_path):
    from banhammer.config import load_config
    cfg = load_config(str(_write_cfg(tmp_path)))
    assert cfg["agent"]["whitelist_sync_interval"] == 600
