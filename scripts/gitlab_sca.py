"""Build a read-only GitLab job from validated setup inputs."""

_GITLAB_SCAN = """\
set -eu
umask 077
case "$CI_JOB_ID" in ''|*[!0-9]*) exit 2 ;; esac
if [ ! -w "$CI_PROJECT_DIR" ]; then
  echo "DepReach needs a checkout writable by the non-root image user for job artifacts." >&2
  exit 4
fi
work="$(mktemp -d /tmp/depreach.XXXXXXXX)"
cd "$work"
env -i HOME="$work" XDG_CACHE_HOME="$work/cache" VDB_HOME="$work/vdb" VDB_CACHE="$work/vdb-cache" \\
  PATH=/usr/local/bin:/usr/bin:/bin LANG=C.UTF-8 \\
  /opt/depreach/bin/python -I -B -m depreach ci "$CI_PROJECT_DIR" \\
  --output "$CI_PROJECT_DIR/.depreach-ci/$CI_JOB_ID" --fail-on """


def generate(args, included, inputs):
    # A standalone pipeline must have at least one regular stage. In an
    # include, use the built-in .pre stage regardless of custom stage names.
    signals = "".join(f" --{key}" + ("" if value == "true" else f" {value}")
                      for key, value in inputs.items())
    if args.python_version:
        signals += " --python-version " + args.python_version
    if args.require_complete:
        signals += " --require-complete"
    name = "depreach-sca" if args.sca else "depreach-review"
    return {name: {
        "stage": ".pre" if included else "test",
        "inherit": {"default": False, "variables": False},
        "dependencies": [],
        "image": {"name": args.image, "entrypoint": [""]},
        "variables": {"GIT_STRATEGY": "clone", "FF_DISABLE_UMASK_FOR_DOCKER_EXECUTOR": "true"},
        "rules": [{"if": '$CI_PIPELINE_SOURCE == "merge_request_event"'},
                  {"if": '$CI_PIPELINE_SOURCE == "web"'}, {"if": "$CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH"}],
        "script": [_GITLAB_SCAN + args.fail_on + signals + "\n"],
        "artifacts": {"when": "always", "paths": [".depreach-ci/$CI_JOB_ID/"], "expire_in": "7 days"},
    }}
