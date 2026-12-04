from lakayshelter.session import IdleTimer, UnlockThrottle, prepare_entry

SEED12 = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"
SEED12_MESSY = "  ABANDON abandon\nabandon abandon abandon abandon abandon abandon abandon abandon abandon About \n"


def test_throttle_sequence():
    t = [0.0]
    th = UnlockThrottle(clock=lambda: t[0])
    assert th.seconds_remaining() == 0
    for expected in (1, 2, 4, 8, 16, 30, 30):
        th.record_failure()
        assert th.seconds_remaining() == expected
        t[0] += expected
        assert th.seconds_remaining() == 0
    th.record_success()
    th.record_failure()
    assert th.seconds_remaining() == 1


def test_throttle_counts_down():
    t = [0.0]
    th = UnlockThrottle(clock=lambda: t[0])
    th.record_failure()
    th.record_failure()
    t[0] += 0.5
    assert th.seconds_remaining() == 1.5


def test_idle_timer_expires_after_300s():
    t = [0.0]
    timer = IdleTimer(clock=lambda: t[0])
    timer.touch()
    t[0] = 299.9
    assert timer.expired() is False
    t[0] = 300.0
    assert timer.expired() is True
    timer.touch()
    assert timer.expired() is False


def test_idle_timer_custom_timeout():
    t = [0.0]
    timer = IdleTimer(timeout_s=10, clock=lambda: t[0])
    t[0] = 10
    assert timer.expired() is True


def test_prepare_entry_rules():
    assert prepare_entry("", SEED12_MESSY, False) == (SEED12, "bip39-12")
    assert prepare_entry("", "My Pass Phrase", False) == "Unrecognized format."
    assert prepare_entry("", "My Pass Phrase", True) == ("My Pass Phrase", "other")
    assert prepare_entry("", "   ", True) == "Enter a seed phrase or private key."


def test_prepare_entry_empty_and_exact_other():
    assert prepare_entry("x", "", False) == "Enter a seed phrase or private key."
    raw = "  Case Sensitive  "
    assert prepare_entry("x", raw, True) == (raw, "other")


def test_idle_timeout_from_env():
    from lakayshelter.session import idle_timeout_from_env

    f = idle_timeout_from_env
    assert f({}) == 300
    assert f({"LAKAYSHELTER_IDLE_SECONDS": "20"}) == 20
    assert f({"LAKAYSHELTER_IDLE_SECONDS": "10"}) == 10
    assert f({"LAKAYSHELTER_IDLE_SECONDS": "300"}) == 300
    for bad in ("9", "301", "0", "-20", "abc", "", "20.5", " ", "1e2"):
        assert f({"LAKAYSHELTER_IDLE_SECONDS": bad}) == 300, bad


def test_idle_timeout_constant():
    assert IdleTimer().timeout_s == 300
