#!/bin/sh
set -eu
test -w .
test ! -w /input/main.py
test ! -e .env
test ! -e stamp
touch stamp
case "$(cat requirements.txt)" in
    demo==1.0|demo==1.1) exit 0 ;;
    *) exit 1 ;;
esac
