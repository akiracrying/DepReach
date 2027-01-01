"""Authored operator projections only. No registry or writer required."""
import json

import pytest

from scripts.docker_hub_policy import recognize_rule


REPO = "akiracry/depreach"
TAG = "v1.2.3"
EXACT = r"^v1\.2\.3$"
FAMILY = r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$"
FIELDS = dict(namespace="akiracry", name="depreach", is_private=False,
              immutable_tags_settings=dict(enabled=True, rules=[EXACT]))


def snapshot(rules=None, **changes):
    if rules is not None:
        changes["immutable_tags_settings"] = dict(enabled=True, rules=rules)
    return json.dumps(FIELDS | changes).encode()


def test_only_literal_rule_forms_are_classified():
    raw = snapshot()
    assert recognize_rule(REPO, TAG, raw) == "exact"
    assert recognize_rule(REPO, "v1.2.30", raw) is None
    family = snapshot([FAMILY])
    for tag in (TAG, "v0.0.1", "v10.0.20", "v" + "9" * 59 + ".0.0"):
        assert recognize_rule(REPO, tag, family) == "family"
    assert recognize_rule(REPO, TAG, raw.ljust(4096)) == "exact"


@pytest.mark.parametrize("tag", [
    "latest", "vlatest", "1.2.3", "V1.2.3", "v0.0.0", "v1", "v1.2", "v1.2.3.4",
    "v01.2.3", "v1.02.3", "v1.2.03", "v1..3", "v1.2.3-rc1", "v1.2.3+build",
    "v１.2.3", "v1.2.3\n", "v1.2.*", "v" + "9" * 60 + ".0.0", True, None,
])
def test_invalid_release_even_with_family_rule(tag):
    assert recognize_rule(REPO, tag, snapshot([FAMILY])) is None


@pytest.mark.parametrize("rules", [
    [], [EXACT, EXACT], [EXACT, FAMILY], [EXACT, "unknown"], [None], [True], [{}],
    EXACT, None, [".*"], ["^latest$"], ["^v1.2.3$"], [TAG], [EXACT + "\n"],
    [EXACT[1:]], [EXACT[:-1]], ["(?i)" + EXACT], [r"^v\d+\.\d+\.\d+$"],
    [r"^v[0-9]+\.[0-9]+\.[0-9]+$"], [r"^v(1+)+$"], [" " + FAMILY],
])
def test_no_fuzzy_or_ambiguous_rules(rules):
    assert recognize_rule(REPO, TAG, snapshot(immutable_tags_settings=dict(enabled=True, rules=rules))) is None


@pytest.mark.parametrize("change", [
    dict(namespace="akiracrying"), dict(name="DepReach"), dict(name="depreach/"),
    dict(is_private=True), dict(is_private=0), dict(is_private=None),
    dict(immutable_tags=False), dict(immutable_tags=1), dict(immutable_tags="true"),
    dict(immutable_tags=None), dict(enabled=True), dict(exclusions=["latest"]),
])
def test_require_exact_public_enabled_policy(change):
    assert recognize_rule(REPO, TAG, snapshot(**change)) is None


def test_reject_unbound_and_malformed_inputs():
    raw = snapshot()
    for repo in ("docker.io/" + REPO, REPO.upper(), REPO + "\n", "another/depreach", None):
        assert recognize_rule(repo, TAG, raw) is None
    for field in FIELDS:
        partial = {k: v for k, v in FIELDS.items() if k != field}
        assert recognize_rule(REPO, TAG, json.dumps(partial).encode()) is None
    for bad in (None, {}, "", b"", b"[]", b"\xff", raw.ljust(4097), raw + b"{}",
                raw.replace(b'"enabled":', b'"enabled":false,"enabled":'), br'{"na\u006de":"depreach",' + raw[1:]):
        assert recognize_rule(REPO, TAG, bad) is None


CONFIGURED = [r"^v?0\.3\.27$", r"^v?0\.3\.28$"]


def test_configured_release_pair_only():
    raw = snapshot(CONFIGURED)
    for tag in ("v0.3.27", "0.3.27", "v0.3.28", "0.3.28"):
        assert recognize_rule(REPO, tag, raw) == "exact"
    for tag in ("0.3.26", "v0.3.29", "0.3.270", "v0.3.28-rc1", "v?0.3.27", "vv0.3.28",
                "V0.3.27", "0x3x28", "latest"):
        assert recognize_rule(REPO, tag, raw) is None
    assert recognize_rule(REPO, "1.2.3", snapshot()) is None


@pytest.mark.parametrize("extra", [
    FAMILY, CONFIGURED[0], r"^v0\.3\.28$", "^v?0.3.28$", r"^v?0\.3\.029$", "^latest$",
    r"^v?0\.3\.29$ ", r"^v?0\.3\.[0-9]+$", r"^v?0\.3\.29$|^other$", None, True,
])
def test_one_unrecognized_or_overlapping_rule_invalidates_all(extra):
    assert recognize_rule(REPO, "v0.3.27", snapshot(CONFIGURED + [extra])) is None


def test_settings_are_required_and_unambiguous():
    for settings in (None, {}, [], dict(enabled=True), dict(rules=CONFIGURED),
                     dict(enabled=True, rules=CONFIGURED, enabled_override=True),
                     *(dict(enabled=value, rules=CONFIGURED) for value in (False, 1, None, "true"))):
        assert recognize_rule(REPO, "v0.3.27", snapshot(immutable_tags_settings=settings)) is None
    patch = dict(namespace="akiracry", name="depreach", is_private=False,
                 immutable_tags=True, immutable_tags_rules=CONFIGURED)
    assert recognize_rule(REPO, "v0.3.27", json.dumps(patch).encode()) is None
    rules = [rf"^v?0\.3\.{n}$" for n in range(33)]
    assert recognize_rule(REPO, "v0.3.27", snapshot(rules[:32])) == "exact"
    assert recognize_rule(REPO, "v0.3.27", snapshot(rules)) is None
