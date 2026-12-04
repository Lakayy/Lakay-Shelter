import re

from lakayshelter import bench


def test_bench_main_prints_expected_format(monkeypatch, capsys):
    monkeypatch.setattr(bench, "derive_key", lambda password, params: b"\x00" * 32)
    seconds = bench.main()
    assert isinstance(seconds, float)
    lines = capsys.readouterr().out.splitlines()
    assert re.fullmatch(r"Argon2id default params: \d+\.\d{2} s", lines[0])
    assert lines[1] == "Target: 0.50–1.50 s"
