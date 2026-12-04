import argparse
import asyncio
import secrets
import textwrap
import threading
import time
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from banhammer.cli import Agent, cmd_init, cmd_show_key


def _make_config(tmp_path):
    return {
        "api": {
            "bind": "127.0.0.1",
            "port": 18443,  # Use high port for tests
            "api_key": "bh_testapikey1234567890abcdef1234",
        },
        "agent": {
            "server_id": "test-server",
            "poll_interval": 60,
            "heartbeat_interval": 300,
        },
        "fail2ban": {
            "log_path": str(tmp_path / "fail2ban.log"),
            "client_path": "/usr/bin/fail2ban-client",
        },
        "storage": {
            "db_path": str(tmp_path / "banhammer.db"),
            "retention_days": 90,
        },
    }


def test_agent_init_creates_db(tmp_path):
    (tmp_path / "fail2ban.log").write_text("")
    config = _make_config(tmp_path)
    agent = Agent(config)
    assert agent.db is not None


@patch("banhammer.cli.Poller")
def test_agent_enqueues_log_events_to_db(mock_poller_cls, tmp_path):
    log_file = tmp_path / "fail2ban.log"
    log_file.write_text("")  # Start with empty log
    config = _make_config(tmp_path)
    mock_poller_cls.return_value.poll.return_value = {}

    agent = Agent(config)

    # Append a log line AFTER tailer init (tailer seeks to EOF on init)
    with open(log_file, "a") as f:
        f.write("2026-03-15 06:09:12,345 fail2ban.actions        [1]: NOTICE  [sshd] Ban 1.2.3.4\n")

    # Run one monitoring cycle manually
    agent._monitor_once()

    assert agent.db.count_events() >= 1
    events = agent.db.get_events(limit=10, offset=0)
    ban_events = [e for e in events if e["type"] == "ban"]
    assert len(ban_events) >= 1
    assert ban_events[0]["ip"] == "1.2.3.4"


def test_cmd_init_generates_api_key(tmp_path, monkeypatch):
    config_dir = tmp_path / "etc"
    data_dir = tmp_path / "data"
    monkeypatch.setattr("banhammer.cli.CONFIG_DIR", config_dir)
    monkeypatch.setattr("banhammer.cli.DATA_DIR", data_dir)

    cmd_init(argparse.Namespace())

    config_file = config_dir / "config.toml"
    assert config_file.exists()
    content = config_file.read_text()
    assert "[api]" in content
    assert "api_key" in content
    assert "bh_" in content
    # Should NOT have [backend]
    assert "[backend]" not in content


# --- init mit vorgegebenen Werten, show-key ---

@pytest.fixture
def dirs(tmp_path, monkeypatch):
    monkeypatch.setattr("banhammer.cli.CONFIG_DIR", tmp_path / "etc")
    monkeypatch.setattr("banhammer.cli.DATA_DIR", tmp_path / "data")
    monkeypatch.delenv("BANHAMMER_API_KEY", raising=False)
    monkeypatch.delenv("BANHAMMER_PATH_PREFIX", raising=False)
    monkeypatch.delenv("BANHAMMER_SERVER_ID", raising=False)
    return tmp_path / "etc"


def test_cmd_init_takes_credentials_from_environment(dirs, monkeypatch):
    monkeypatch.setenv("BANHAMMER_API_KEY", "bh_" + "a1" * 16)
    monkeypatch.setenv("BANHAMMER_PATH_PREFIX", "/488b13e5bb15")
    cmd_init(argparse.Namespace())
    content = (dirs / "config.toml").read_text()
    assert 'api_key = "bh_' + "a1" * 16 + '"' in content
    assert 'path_prefix = "/488b13e5bb15"' in content


def test_cmd_init_accepts_prefix_without_slash(dirs, monkeypatch):
    monkeypatch.setenv("BANHAMMER_PATH_PREFIX", "488b13e5bb15")
    cmd_init(argparse.Namespace())
    assert 'path_prefix = "/488b13e5bb15"' in (dirs / "config.toml").read_text()


def test_cmd_init_options_set_sudo_fallback_and_server_id(dirs):
    cmd_init(argparse.Namespace(use_sudo=True, allow_http_fallback=True, server_id="voodoo",
                                fail2ban_client="/usr/local/bin/fail2ban-client"))
    content = (dirs / "config.toml").read_text()
    assert "use_sudo = true" in content
    assert "[geo]\nallow_http_fallback = true" in content
    assert 'server_id = "voodoo"' in content
    assert 'client_path = "/usr/local/bin/fail2ban-client"' in content


def test_cmd_init_defaults_leave_sudo_and_fallback_off(dirs):
    cmd_init(argparse.Namespace())
    content = (dirs / "config.toml").read_text()
    assert "use_sudo" not in content
    assert "allow_http_fallback" not in content


def test_cmd_init_config_is_loadable(dirs):
    from banhammer.config import load_config
    cmd_init(argparse.Namespace(use_sudo=True, allow_http_fallback=True))
    config = load_config(str(dirs / "config.toml"))
    assert config["fail2ban"]["use_sudo"] is True
    assert config["geo"]["allow_http_fallback"] is True


@pytest.mark.parametrize("env,value", [
    ("BANHAMMER_API_KEY", 'bh_abc"\n[evil]'),   # TOML-Einschleusung
    ("BANHAMMER_API_KEY", "kein-praefix-1234567890"),
    ("BANHAMMER_API_KEY", "bh_kurz"),
    ("BANHAMMER_PATH_PREFIX", "/a b"),
    ("BANHAMMER_PATH_PREFIX", "/../etc"),
    ("BANHAMMER_PATH_PREFIX", "/abc"),            # zu kurz
    ("BANHAMMER_SERVER_ID", 'x"\n[evil]'),
])
def test_cmd_init_rejects_invalid_values_and_writes_nothing(dirs, monkeypatch, env, value):
    monkeypatch.setenv(env, value)
    with pytest.raises(SystemExit) as exc:
        cmd_init(argparse.Namespace())
    assert exc.value.code == 2
    assert not (dirs / "config.toml").exists()


def test_cmd_init_keeps_existing_config(dirs):
    cmd_init(argparse.Namespace())
    first = (dirs / "config.toml").read_text()
    cmd_init(argparse.Namespace())
    assert (dirs / "config.toml").read_text() == first


def test_cmd_init_config_file_is_private(dirs):
    cmd_init(argparse.Namespace())
    assert oct((dirs / "config.toml").stat().st_mode & 0o777) == "0o600"


def test_show_key_prints_key_and_prefix(dirs, capsys):
    cmd_init(argparse.Namespace())
    capsys.readouterr()
    cmd_show_key(argparse.Namespace(config=str(dirs / "config.toml"), domain=None, field=None))
    out = capsys.readouterr().out
    assert "bh_" in out and "Path prefix: /" in out


def test_show_key_prints_full_url_for_domain(dirs, capsys):
    cmd_init(argparse.Namespace())
    capsys.readouterr()
    cmd_show_key(argparse.Namespace(config=str(dirs / "config.toml"), domain="example.org", field=None))
    assert "URL:      https://example.org/" in capsys.readouterr().out


def test_show_key_field_prints_only_the_value(dirs, capsys):
    cmd_init(argparse.Namespace())
    capsys.readouterr()  # Ausgabe von init verwerfen
    cmd_show_key(argparse.Namespace(config=str(dirs / "config.toml"), domain=None, field="path_prefix"))
    out = capsys.readouterr().out.strip()
    assert out.startswith("/") and "\n" not in out and "bh_" not in out


def test_show_key_rejects_odd_domain(dirs):
    cmd_init(argparse.Namespace())
    with pytest.raises(SystemExit):
        cmd_show_key(argparse.Namespace(config=str(dirs / "config.toml"), domain="a b;rm", field=None))


def test_show_key_without_config_explains(dirs, capsys):
    with pytest.raises(SystemExit) as exc:
        cmd_show_key(argparse.Namespace(config=str(dirs / "gibt-es-nicht.toml"), domain=None, field=None))
    assert exc.value.code == 1
    assert "banhammer-agent init" in capsys.readouterr().err


# --- Fehlerverhalten des Poll-Laufs, Logging, Geheimnisse ---

@patch("banhammer.cli.Poller")
def test_failed_poll_is_retried_after_the_interval_not_every_cycle(mock_poller_cls, tmp_path):
    (tmp_path / "fail2ban.log").write_text("")
    mock_poller_cls.return_value.poll.side_effect = RuntimeError("fail2ban-client failed")
    agent = Agent(_make_config(tmp_path))
    agent._monitor_once()
    agent._monitor_once()
    agent._monitor_once()
    assert mock_poller_cls.return_value.poll.call_count == 1


@patch("banhammer.cli.Poller")
def test_agent_polls_without_ip_details(mock_poller_cls, tmp_path):
    (tmp_path / "fail2ban.log").write_text("")
    mock_poller_cls.return_value.poll.return_value = {}
    Agent(_make_config(tmp_path))._monitor_once()
    mock_poller_cls.return_value.poll.assert_called_once_with(with_details=False)


def test_invalid_api_key_is_not_echoed(dirs, monkeypatch, capsys):
    monkeypatch.setenv("BANHAMMER_API_KEY", "bh_geheimergeheimergeheimer!")
    with pytest.raises(SystemExit):
        cmd_init(argparse.Namespace())
    assert "geheimer" not in capsys.readouterr().err


def test_init_rejects_trailing_newline(dirs, monkeypatch):
    monkeypatch.setenv("BANHAMMER_API_KEY", "bh_" + "a1" * 16 + "\n")
    with pytest.raises(SystemExit):
        cmd_init(argparse.Namespace())
    assert not (dirs / "config.toml").exists()


def test_logging_hides_httpx_urls_and_tokens():
    import logging
    from banhammer.cli import setup_logging

    setup_logging()
    assert logging.getLogger("httpx").getEffectiveLevel() >= logging.WARNING

    record = logging.LogRecord(
        "uvicorn.error", logging.INFO, __file__, 1,
        '%s - "WebSocket %s" [accepted]', ("1.2.3.4:5", "/p/api/v1/ws?token=bh_secret123&x=1"), None,
    )
    for f in logging.getLogger("uvicorn.error").filters:
        f.filter(record)
    assert "bh_secret123" not in record.getMessage()
    assert "token=***&x=1" in record.getMessage()


def test_status_does_not_create_a_missing_database(tmp_path, capsys):
    from banhammer.cli import cmd_status
    cfg = tmp_path / "config.toml"
    cfg.write_text(
        '[api]\napi_key = "bh_testapikey1234567890abcdef1234"\n'
        f'[storage]\ndb_path = "{tmp_path}/none.db"\n'
    )
    cmd_status(argparse.Namespace(config=str(cfg)))
    assert not (tmp_path / "none.db").exists()
    assert "No database yet" in capsys.readouterr().out


# --- Whitelist wird in fail2ban erneut gesetzt (0.4.2) ---

@patch("banhammer.cli.Poller")
def test_agent_sets_the_whitelist_in_the_first_cycle_and_then_at_the_interval(mock_poller_cls, tmp_path):
    (tmp_path / "fail2ban.log").write_text("")
    mock_poller_cls.return_value.poll.return_value = {}
    mock_poller_cls.return_value.apply_whitelist.return_value = (2, 0)
    config = _make_config(tmp_path)
    config["agent"]["whitelist_sync_interval"] = 600
    agent = Agent(config)
    agent.db.whitelist_add("203.0.113.9")

    agent._monitor_once()
    agent._monitor_once()
    assert mock_poller_cls.return_value.apply_whitelist.call_count == 1
    args, kwargs = mock_poller_cls.return_value.apply_whitelist.call_args
    assert args == (["203.0.113.9"],)
    assert kwargs["is_listed"] == agent.db.whitelist_contains

    agent._last_whitelist_sync -= 601  # interval has passed
    agent._monitor_once()
    assert mock_poller_cls.return_value.apply_whitelist.call_count == 2


@patch("banhammer.cli.Poller")
def test_agent_does_not_call_fail2ban_for_an_empty_whitelist(mock_poller_cls, tmp_path):
    (tmp_path / "fail2ban.log").write_text("")
    mock_poller_cls.return_value.poll.return_value = {}
    Agent(_make_config(tmp_path))._monitor_once()
    mock_poller_cls.return_value.apply_whitelist.assert_not_called()


@patch("banhammer.cli.Poller")
def test_failing_whitelist_sync_does_not_stop_the_cycle(mock_poller_cls, tmp_path):
    (tmp_path / "fail2ban.log").write_text("")
    mock_poller_cls.return_value.poll.return_value = {}
    mock_poller_cls.return_value.apply_whitelist.side_effect = RuntimeError("fail2ban down")
    agent = Agent(_make_config(tmp_path))
    agent.db.whitelist_add("203.0.113.9")
    agent._monitor_once()  # must not raise
    assert mock_poller_cls.return_value.apply_whitelist.call_count == 1


# --- Ereignisse gehen bei Neustart und Pause nicht verloren (0.4.3) ---

_BAN = "2026-03-15 06:09:12,345 fail2ban.actions        [1]: NOTICE  [sshd] Ban {ip}\n"


@patch("banhammer.cli.Poller")
def test_events_written_while_the_agent_was_stopped_are_stored_after_restart(mock_poller_cls, tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    mock_poller_cls.return_value.poll.return_value = {}
    config = _make_config(tmp_path)

    first = Agent(config)
    with open(log, "a") as f:
        f.write(_BAN.format(ip="1.1.1.1"))
    first._monitor_once()
    assert first.db.count_events() == 1

    with open(log, "a") as f:  # the agent is down: restart, update
        f.write(_BAN.format(ip="2.2.2.2").replace("06:09:12", "06:10:12") +
                _BAN.format(ip="3.3.3.3").replace("06:09:12", "06:11:12"))
    second = Agent(config)
    second._monitor_once()
    assert sorted(e["ip"] for e in second.db.get_events(limit=10, offset=0)) == ["1.1.1.1", "2.2.2.2", "3.3.3.3"]


@patch("banhammer.cli.Poller")
def test_a_cycle_takes_at_most_max_events_and_the_rest_follows(mock_poller_cls, tmp_path):
    import banhammer.cli as cli
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    mock_poller_cls.return_value.poll.return_value = {}
    agent = Agent(_make_config(tmp_path))
    with open(log, "a") as f:
        for i in range(1, 8):
            f.write(f"2026-03-15 06:09:{i:02d},000 fail2ban.actions        [1]: NOTICE  [sshd] Ban 10.0.0.{i}\n")
    with patch.object(cli, "MAX_EVENTS_PER_CYCLE", 3):
        agent._monitor_once()
        assert agent.db.count_events() == 3
        agent._monitor_once()
        assert agent.db.count_events() == 6
        agent._monitor_once()
        assert agent.db.count_events() == 7


@patch("banhammer.cli.Poller")
def test_the_log_position_is_saved_after_a_cycle(mock_poller_cls, tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    mock_poller_cls.return_value.poll.return_value = {}
    agent = Agent(_make_config(tmp_path))
    with open(log, "a") as f:
        f.write(_BAN.format(ip="1.1.1.1"))
    agent._monitor_once()
    saved = agent.db.get_tailer_state()
    assert saved["position"] == log.stat().st_size
    assert saved["log_path"] == str(log)


@patch("banhammer.cli.Poller")
def test_caught_up_events_are_not_broadcast_as_live(mock_poller_cls, tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    mock_poller_cls.return_value.poll.return_value = {}
    agent = Agent(_make_config(tmp_path))
    agent._loop = MagicMock()
    agent._last_poll = time.time()  # no status broadcast in this cycle
    with patch("banhammer.cli.asyncio.run_coroutine_threadsafe") as send:
        with open(log, "a") as f:
            f.write(_BAN.format(ip="1.1.1.1"))  # 2026-03-15, long ago
        agent._monitor_once()
    send.assert_not_called()
    assert agent.db.count_events() == 1


@patch("banhammer.cli.Poller")
def test_a_fresh_event_is_still_broadcast_live(mock_poller_cls, tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    mock_poller_cls.return_value.poll.return_value = {}
    agent = Agent(_make_config(tmp_path))
    agent._loop = MagicMock()
    agent._last_poll = time.time()
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with patch("banhammer.cli.asyncio.run_coroutine_threadsafe") as send:
        with open(log, "a") as f:
            f.write(f"{now},000 fail2ban.actions        [1]: NOTICE  [sshd] Ban 1.1.1.1\n")
        agent._monitor_once()
    assert send.call_count == 1


# --- GeoLite2 bleibt auch bei langer Laufzeit aktuell ---

class _StopLoop(Exception):
    pass


def _run_geodb_loop(agent, db_path, sleeps, downloads, steps):
    """Run the refresh loop for `steps` sleeps; record the sleeps and the downloads."""
    async def fake_sleep(delay):
        sleeps.append(delay)
        if len(sleeps) > steps:
            raise _StopLoop

    def fake_download(key, path):
        downloads.append(path)
        return downloads_result.pop(0)

    downloads_result = list(agent._test_results)
    with patch("banhammer.cli.asyncio.sleep", fake_sleep), \
         patch("banhammer.cli.download_geodb", fake_download):
        with pytest.raises(_StopLoop):
            asyncio.run(agent._geodb_refresh_loop(str(db_path), "key"))


@patch("banhammer.cli.Poller")
def test_geodb_loop_does_not_download_a_fresh_file(_poller, tmp_path):
    (tmp_path / "fail2ban.log").write_text("")
    db = tmp_path / "GeoLite2-City.mmdb"
    db.write_bytes(b"x")
    agent = Agent(_make_config(tmp_path))
    agent._test_results = []
    sleeps, downloads = [], []
    _run_geodb_loop(agent, db, sleeps, downloads, steps=2)
    assert downloads == []
    assert sleeps[:3] == [86400, 86400, 86400]


@patch("banhammer.cli.Poller")
def test_geodb_loop_downloads_an_old_file_and_reloads(_poller, tmp_path):
    import os

    (tmp_path / "fail2ban.log").write_text("")
    db = tmp_path / "GeoLite2-City.mmdb"
    db.write_bytes(b"x")
    old = time.time() - 40 * 86400
    os.utime(db, (old, old))
    agent = Agent(_make_config(tmp_path))
    agent.geo = MagicMock()
    agent._test_results = [True]
    sleeps, downloads = [], []
    _run_geodb_loop(agent, db, sleeps, downloads, steps=1)
    assert downloads == [str(db)]
    agent.geo.reload.assert_called_once_with(str(db))
    assert sleeps[0] == 3600  # stale at start: first look after an hour
    assert sleeps[1] == 86400  # then the normal interval


@patch("banhammer.cli.Poller")
def test_geodb_loop_retries_after_an_hour_when_the_download_fails(_poller, tmp_path):
    import os

    (tmp_path / "fail2ban.log").write_text("")
    db = tmp_path / "GeoLite2-City.mmdb"
    db.write_bytes(b"x")
    old = time.time() - 40 * 86400
    os.utime(db, (old, old))
    agent = Agent(_make_config(tmp_path))
    agent.geo = MagicMock()
    agent._test_results = [False, False]
    sleeps, downloads = [], []
    _run_geodb_loop(agent, db, sleeps, downloads, steps=2)
    assert len(downloads) == 2
    agent.geo.reload.assert_not_called()
    assert sleeps[:3] == [3600, 3600, 3600]
