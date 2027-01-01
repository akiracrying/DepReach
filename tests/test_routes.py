"""Argument validation for the explicit two-file Express route mode."""
import pytest

from scripts import routes


SELECTION = {
    "--framework": "express", "--source": "api.js", "--app": "app",
    "--handler": "submit", "--target": "parse", "--target-source": "util.js",
    "--source-sha256": "a" * 64, "--target-sha256": "b" * 64, "--target-start-byte": "7",
}


def refuse(root, capsys, selection, *extra):
    args = [str(root), *(part for pair in selection.items() for part in pair), *extra]
    with pytest.raises(SystemExit) as error:
        routes.main(args)
    assert error.value.code == 2
    output = capsys.readouterr()
    assert not output.out and "error:" in output.err


@pytest.mark.parametrize("flag", SELECTION)
def test_missing_or_duplicate_selection(tmp_path, capsys, flag):
    incomplete = SELECTION.copy()
    value = incomplete.pop(flag)
    refuse(tmp_path, capsys, incomplete)
    refuse(tmp_path, capsys, SELECTION, flag, value)


@pytest.mark.parametrize("extra", [("--depends",), ("--provider", "read"), ("--json", "--json")])
def test_unsupported_import_flags(tmp_path, capsys, extra):
    refuse(tmp_path, capsys, SELECTION, *extra)


@pytest.mark.parametrize("flag,value", [
    ("--framework", "fastapi"), ("--target-source", "API.js"), ("--target-source", "util.ts"),
    ("--target-source", "other/util.js"), ("--target-source", "../util.js"),
    ("--source-sha256", "a" * 63), ("--target-sha256", "X" * 64),
    ("--target-start-byte", "-1"), ("--target-start-byte", "1.5"), ("--target-start-byte", "262144"),
    ("--target", "util.parse"), ("--handler", ""),
])
def test_invalid_import_selection(tmp_path, capsys, flag, value):
    refuse(tmp_path, capsys, {**SELECTION, flag: value})
