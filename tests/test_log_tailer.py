from banhammer.log_tailer import parse_fail2ban_line, LogTailer


def test_parse_ban_line():
    line = "2026-03-15 06:09:12,345 fail2ban.actions        [12345]: NOTICE  [sshd] Ban 203.0.113.42"
    event = parse_fail2ban_line(line)
    assert event is not None
    assert event["type"] == "ban"
    assert event["jail"] == "sshd"
    assert event["ip"] == "203.0.113.42"
    assert event["timestamp"].year == 2026


def test_parse_unban_line():
    line = "2026-03-15 06:19:12,345 fail2ban.actions        [12345]: NOTICE  [sshd] Unban 203.0.113.42"
    event = parse_fail2ban_line(line)
    assert event is not None
    assert event["type"] == "unban"
    assert event["jail"] == "sshd"
    assert event["ip"] == "203.0.113.42"


def test_parse_irrelevant_line():
    line = "2026-03-15 06:09:12,345 fail2ban.filter          [12345]: INFO    [sshd] Found 203.0.113.42"
    event = parse_fail2ban_line(line)
    assert event is None


def test_parse_empty_line():
    assert parse_fail2ban_line("") is None
    assert parse_fail2ban_line("\n") is None


def test_log_tailer_reads_new_lines(tmp_path):
    log_file = tmp_path / "fail2ban.log"
    log_file.write_text("")
    tailer = LogTailer(str(log_file))
    with open(log_file, "a") as f:
        f.write("2026-03-15 06:09:12,345 fail2ban.actions        [12345]: NOTICE  [sshd] Ban 1.2.3.4\n")
    events = list(tailer.poll())
    assert len(events) == 1
    assert events[0]["type"] == "ban"


def test_log_tailer_handles_rotation(tmp_path):
    log_file = tmp_path / "fail2ban.log"
    log_file.write_text(
        "2026-03-15 06:00:00,000 fail2ban.actions        [1]: NOTICE  [sshd] Ban 1.1.1.1\n"
    )
    tailer = LogTailer(str(log_file))
    list(tailer.poll())  # consume existing

    # Simulate rotation: truncate file and write new content
    log_file.write_text("")
    with open(log_file, "a") as f:
        f.write("2026-03-15 07:00:00,000 fail2ban.actions        [1]: NOTICE  [sshd] Ban 2.2.2.2\n")
    events = list(tailer.poll())
    assert len(events) == 1
    assert events[0]["ip"] == "2.2.2.2"


LINE = "2026-03-15 06:09:12,345 fail2ban.actions        [12345]: NOTICE  [sshd] Ban {ip}\n"


def test_log_tailer_waits_for_incomplete_line(tmp_path):
    log_file = tmp_path / "fail2ban.log"
    log_file.write_text("")
    tailer = LogTailer(str(log_file))
    full = LINE.format(ip="1.2.3.45")
    with open(log_file, "a") as f:
        f.write(full[:-3])  # "... Ban 1.2.3" is still being written
    assert list(tailer.poll()) == []
    with open(log_file, "a") as f:
        f.write(full[-3:])
    events = list(tailer.poll())
    assert [e["ip"] for e in events] == ["1.2.3.45"]
    assert list(tailer.poll()) == []  # not read twice


def test_log_tailer_reads_line_again_when_consumer_fails(tmp_path):
    log_file = tmp_path / "fail2ban.log"
    log_file.write_text("")
    tailer = LogTailer(str(log_file))
    with open(log_file, "a") as f:
        f.write(LINE.format(ip="1.1.1.1") + LINE.format(ip="2.2.2.2"))
    gen = tailer.poll()
    assert next(gen)["ip"] == "1.1.1.1"
    gen.close()  # the consumer failed on the first event
    assert [e["ip"] for e in tailer.poll()] == ["1.1.1.1", "2.2.2.2"]
    assert list(tailer.poll()) == []


def test_log_tailer_survives_interrupted_poll_without_false_rotation(tmp_path):
    log_file = tmp_path / "fail2ban.log"
    log_file.write_text("")
    tailer = LogTailer(str(log_file))
    with open(log_file, "a") as f:
        f.write(LINE.format(ip="1.1.1.1") + LINE.format(ip="2.2.2.2") + LINE.format(ip="3.3.3.3"))
    gen = tailer.poll()
    next(gen)
    next(gen)  # the first line is done, the consumer stops on the second
    gen.close()
    # Continues after the first line. A false rotation would start at the top again.
    assert [e["ip"] for e in tailer.poll()] == ["2.2.2.2", "3.3.3.3"]


def test_timestamp_is_server_local_time_converted_to_utc(monkeypatch):
    import time
    monkeypatch.setenv("TZ", "Europe/Berlin")
    time.tzset()
    try:
        event = parse_fail2ban_line(LINE.format(ip="1.2.3.4"))  # 06:09:12 in March, CET
    finally:
        monkeypatch.undo()
        time.tzset()
    assert event["timestamp"].isoformat() == "2026-03-15T05:09:12+00:00"


# --- Weiterlesen nach Pause, Neustart und Rotation (0.4.3) ---

import os


def _ips(events):
    return [e["ip"] for e in events]


def _append(path, *ips):
    with open(path, "a") as f:
        for ip in ips:
            f.write(LINE.format(ip=ip))


def test_state_has_path_inode_position_and_fingerprint(tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    tailer = LogTailer(str(log))
    _append(log, "1.1.1.1")
    list(tailer.poll())
    state = tailer.state()
    assert state["log_path"] == str(log)
    assert state["inode"] == os.stat(log).st_ino
    assert state["position"] == os.path.getsize(log)
    assert state["fingerprint"]


def test_restart_continues_where_the_tailer_stopped(tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    first = LogTailer(str(log))
    _append(log, "1.1.1.1")
    assert _ips(first.poll()) == ["1.1.1.1"]
    state = first.state()
    _append(log, "2.2.2.2", "3.3.3.3")  # written while the agent was not running
    second = LogTailer(str(log), state=state)
    assert _ips(second.poll()) == ["2.2.2.2", "3.3.3.3"]
    assert list(second.poll()) == []


def test_without_state_the_tailer_starts_at_the_end(tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text(LINE.format(ip="1.1.1.1"))
    tailer = LogTailer(str(log))
    assert list(tailer.poll()) == []


def test_state_of_another_log_path_is_ignored(tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text(LINE.format(ip="1.1.1.1"))
    state = {"log_path": "/var/log/elsewhere.log", "inode": 1, "position": 0, "fingerprint": None}
    assert list(LogTailer(str(log), state=state).poll()) == []


def test_restart_after_rotation_reads_the_end_of_the_old_file_first(tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    first = LogTailer(str(log))
    _append(log, "1.1.1.1")
    list(first.poll())
    state = first.state()
    _append(log, "2.2.2.2")                       # written to the old file during the pause
    os.rename(log, tmp_path / "fail2ban.log.1")  # logrotate
    _append(log, "3.3.3.3", "4.4.4.4")            # and the new file
    second = LogTailer(str(log), state=state)
    assert _ips(second.poll()) == ["2.2.2.2", "3.3.3.3", "4.4.4.4"]
    assert list(second.poll()) == []


def test_rotation_while_running_does_not_lose_the_end_of_the_old_file(tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    tailer = LogTailer(str(log))
    _append(log, "1.1.1.1")
    list(tailer.poll())
    _append(log, "2.2.2.2")                       # after the last poll, before the rotation
    os.rename(log, tmp_path / "fail2ban.log.1")
    _append(log, "3.3.3.3")
    assert _ips(tailer.poll()) == ["2.2.2.2", "3.3.3.3"]


def test_rotation_with_date_suffix_is_found_too(tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    tailer = LogTailer(str(log))
    _append(log, "1.1.1.1")
    list(tailer.poll())
    _append(log, "2.2.2.2")
    os.rename(log, tmp_path / "fail2ban.log-20261204")
    _append(log, "3.3.3.3")
    assert _ips(tailer.poll()) == ["2.2.2.2", "3.3.3.3"]


def test_restart_when_the_old_file_is_gone_reads_the_new_file_from_the_top(tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    first = LogTailer(str(log))
    _append(log, "1.1.1.1")
    list(first.poll())
    state = first.state()
    os.remove(log)                                # rotated away and deleted or compressed
    _append(log, "2.2.2.2")
    assert _ips(LogTailer(str(log), state=state).poll()) == ["2.2.2.2"]


def test_restart_after_truncation_reads_from_the_top(tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    first = LogTailer(str(log))
    _append(log, "1.1.1.1", "2.2.2.2")
    list(first.poll())
    state = first.state()
    log.write_text("")                            # copytruncate
    _append(log, "3.3.3.3")
    assert _ips(LogTailer(str(log), state=state).poll()) == ["3.3.3.3"]


def test_restart_does_not_take_a_half_written_line(tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    first = LogTailer(str(log))
    _append(log, "1.1.1.1")
    list(first.poll())
    state = first.state()
    full = LINE.format(ip="1.2.3.45")
    with open(log, "a") as f:
        f.write(full[:-3])
    second = LogTailer(str(log), state=state)
    assert list(second.poll()) == []
    with open(log, "a") as f:
        f.write(full[-3:])
    assert _ips(second.poll()) == ["1.2.3.45"]


def test_compressed_neighbour_is_not_mistaken_for_the_rotated_file(tmp_path):
    log = tmp_path / "fail2ban.log"
    log.write_text("")
    tailer = LogTailer(str(log))
    _append(log, "1.1.1.1")
    list(tailer.poll())
    os.rename(log, tmp_path / "fail2ban.log.1.gz")  # a name that is never read as text
    _append(log, "2.2.2.2")
    assert _ips(tailer.poll()) == ["2.2.2.2"]
