"""Use the runner's trusted Composer libraries on synthetic JSON only."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

import pytest


_COMPOSER = os.environ.get("DEPREACH_COMPOSER_BINARY")
pytestmark = pytest.mark.skipif(sys.platform != "linux" or not _COMPOSER,
                                reason="requires an explicitly provisioned Composer executable on Linux")
_MANIFEST = {"name": "example/app", "require-dev": {"example/check": "3.0.0"},
             "require": {"example/bridge": "^1.0"}}
_RAW = json.dumps(_MANIFEST, indent=2).encode()
_CHANGED = _RAW.replace(b"^1.0", b"^1.1")
_LOCK = {
    "packages": [
        {"name": "example/bridge", "version": "1.2.3", "require": {"example/leaf": "~2.3.0"}},
        {"name": "example/leaf", "version": "2.3.5", "require": {}},
    ],
    "packages-dev": [{"name": "example/check", "version": "3.0.0", "require": {}}],
}
_CASES = [
    ("packages", 0, "2.0.0", _MANIFEST["require"]["example/bridge"]),
    ("packages", 1, "2.4.0", _LOCK["packages"][0]["require"]["example/leaf"]),
    ("packages-dev", 0, "3.0.1", _MANIFEST["require-dev"]["example/check"]),
]
_ORACLE = r"""
use Composer\Package\Locker;
use Composer\Semver\Semver;

$autoload = 'phar://' . $argv[1] . '/vendor/autoload.php';
if (is_file($autoload)) {
    require $autoload;
} elseif ($argv[2] === '/usr/bin/composer') {
    require '/usr/share/php/Composer/autoload.php';
} else {
    throw new RuntimeException('Unsupported Composer installation');
}
[$before, $after, $cases] = json_decode(stream_get_contents(STDIN), true, 16, JSON_THROW_ON_ERROR);
$matches = [];
foreach ($cases as [$version, $replacement, $constraint]) {
    $matches[] = [Semver::satisfies($version, $constraint), Semver::satisfies($replacement, $constraint)];
}
echo json_encode([Locker::getContentHash($before), Locker::getContentHash($after), $matches], JSON_THROW_ON_ERROR);
"""


@pytest.fixture(scope="module")
def composer(tmp_path_factory):
    executable = Path(_COMPOSER)
    assert executable.is_absolute() and executable.is_file()
    home = tmp_path_factory.mktemp("composer")
    # PHARs installed as "composer" may need a .phar suffix for the PHP stream
    # wrapper. Load only the library autoloader, never the command entry point.
    phar = shutil.copyfile(executable, home / "composer.phar")
    cases = [(_LOCK[section][index]["version"], version, spec) for section, index, version, spec in _CASES]
    env = {"HOME": str(home), "PATH": "/usr/bin:/bin", "COMPOSER_HOME": str(home),
           "COMPOSER_DISABLE_NETWORK": "1", "COMPOSER_NO_INTERACTION": "1"}
    result = subprocess.run(
        ["/usr/bin/php", "-d", "allow_url_fopen=0", "-d", "auto_prepend_file=", "-d", "auto_append_file=",
         "-d", "disable_functions=exec,system,shell_exec,passthru,proc_open,popen,fsockopen,pfsockopen,"
         "stream_socket_client,socket_connect,curl_exec,curl_multi_exec",
         "-r", _ORACLE, "--", phar, executable.resolve(strict=True)],
        input=json.dumps([_RAW.decode(), _CHANGED.decode(), cases]).encode(), cwd=home, env=env,
        check=True, stdout=subprocess.PIPE, timeout=30)
    return json.loads(result.stdout)


def test_native_manifest_hash_binds_direct_and_development_roots(composer):
    from scripts.composer_graph import roots

    before, after, matches = composer
    assert before != after and all(current for current, _ in matches)
    lock = {**_LOCK, "content-hash": before}
    assert roots(_RAW, lock, include_dev=False) == ["example/bridge"]
    assert roots(_RAW, lock, include_dev=True) == ["example/bridge", "example/check"]
    # The new requirement still permits 1.2.3, but the prior lock is stale.
    with pytest.raises(ValueError):
        roots(_CHANGED, lock, include_dev=True)
    assert roots(_CHANGED, {**lock, "content-hash": after}, include_dev=True) == ["example/bridge", "example/check"]


@pytest.mark.parametrize("case", range(len(_CASES)), ids=["direct", "transitive", "development"])
def test_native_version_mismatch_is_rejected_with_unchanged_content_hash(composer, case):
    from scripts.composer_graph import roots

    digest, _, matches = composer
    assert matches[case] == [True, False]
    section, index, version, _ = _CASES[case]
    rows = list(_LOCK[section])
    rows[index] = {**rows[index], "version": version}
    lock = {**_LOCK, "content-hash": digest, section: rows}
    with pytest.raises(ValueError):
        roots(_RAW, lock, include_dev=True)
