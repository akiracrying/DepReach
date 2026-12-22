#!/bin/sh
set -eu
test -w .
test -f /input/main.py
test ! -w /input/main.py
test ! -e .env
test ! -e stamp
touch stamp
if test -f feature-flags.json || test -f flag-contract.txt; then
    test -f /input/feature-flags.json
    test ! -w /input/feature-flags.json
    test "$(cat requirements.txt)" = demo==1.0
    # Compare exact fixture bytes, including CRLF and the second exporter key.
    read -r enabled disabled mode < flag-contract.txt
    actual="$(sha256sum feature-flags.json)"
    case "${actual%% *}" in
        "$enabled") : ;;
        "$disabled")
            if test "$mode" = required; then
                exit 42
            fi
            test "$mode" = optional ;;
        *) exit 1 ;;
    esac
fi
case "$(cat requirements.txt)" in
    demo==1.0|demo==1.1) exit 0 ;;
    *) exit 1 ;;
esac
