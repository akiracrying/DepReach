#!/bin/sh
set -eu
test -w .
test ! -e .env
test ! -e stamp
touch stamp
if test -f composer-contract.txt || test -f gem-contract.txt || test -f pub-contract.txt || test -f yarn-contract.txt; then
    if test -f yarn-contract.txt; then
        manifest=package.json
        lockfile=yarn.lock
        contract=yarn-contract.txt
    elif test -f pub-contract.txt; then
        manifest=pubspec.yaml
        lockfile=pubspec.lock
        contract=pub-contract.txt
    elif test -f gem-contract.txt; then
        manifest=Gemfile
        lockfile=Gemfile.lock
        contract=gem-contract.txt
    else
        manifest=composer.json
        lockfile=composer.lock
        contract=composer-contract.txt
    fi
    test ! -w /input
    test ! -e /input/.env
    for file in "$manifest" "$lockfile" "$contract"; do
        test -f "/input/$file"
        test ! -w "/input/$file"
        cmp "$file" "/input/$file"
    done
    read -r expected_project old_lock new_lock mode < "$contract"
    project="$(sha256sum "$manifest")"
    lock="$(sha256sum "$lockfile")"
    test "${project%% *}" = "$expected_project"
    case "${lock%% *}/$mode" in
        "$old_lock/baseline") exit 47 ;;
        "$old_lock/accept"|"$old_lock/reject") exit 0 ;;
        "$new_lock/reject") exit 48 ;;
        "$new_lock/accept") exit 0 ;;
        *) exit 1 ;;
    esac
fi
if test -f maven-contract.txt; then
    test ! -w /input
    test ! -e /input/.env
    for file in pom.xml maven-contract.txt; do
        test -f "/input/$file"
        test ! -w "/input/$file"
        cmp "$file" "/input/$file"
    done
    read -r old_pom new_pom mode < maven-contract.txt
    pom="$(sha256sum pom.xml)"
    case "${pom%% *}" in
        "$old_pom") exit 0 ;;
        "$new_pom")
            if test "$mode" = reject; then
                exit 46
            fi
            test "$mode" = accept
            exit 0 ;;
        *) exit 1 ;;
    esac
fi
if test -f Sample.csproj || test -f nuget-contract.txt; then
    test ! -w /input
    test ! -e /input/.env
    for file in Sample.csproj packages.lock.json nuget-contract.txt; do
        test -f "/input/$file"
        test ! -w "/input/$file"
        cmp "$file" "/input/$file"
    done
    read -r old_project old_lock new_project new_lock mode < nuget-contract.txt
    project="$(sha256sum Sample.csproj)"
    lock="$(sha256sum packages.lock.json)"
    # Accept only one of the two complete pairs, never a partial edit.
    case "${project%% *}/${lock%% *}" in
        "$old_project/$old_lock") exit 0 ;;
        "$new_project/$new_lock")
            if test "$mode" = reject; then
                exit 45
            fi
            test "$mode" = accept
            exit 0 ;;
        *) exit 1 ;;
    esac
fi
if test -f go.mod || test -f go-contract.txt; then
    test -f /input/go.mod
    test ! -w /input/go.mod
    test -f /input/go.sum
    test ! -w /input/go.sum
    read -r old_mod old_sum new_mod new_sum mode < go-contract.txt
    module="$(sha256sum go.mod)"
    sums="$(sha256sum go.sum)"
    # A mix of old and new files must fail in either mode.
    case "${module%% *}/${sums%% *}" in
        "$old_mod/$old_sum") exit 0 ;;
        "$new_mod/$new_sum")
            if test "$mode" = reject; then
                exit 43
            fi
            test "$mode" = accept
            exit 0 ;;
        *) exit 1 ;;
    esac
fi
if test -f pnpm-lock.yaml || test -f pnpm-contract.txt; then
    test ! -w /input
    test ! -e node_modules
    for file in package.json pnpm-lock.yaml pnpm-contract.txt; do
        test -f "/input/$file"
        test ! -w "/input/$file"
        cmp "$file" "/input/$file"
    done
    read -r expected_manifest old_lock new_lock mode < pnpm-contract.txt
    manifest="$(sha256sum package.json)"
    lock="$(sha256sum pnpm-lock.yaml)"
    test "${manifest%% *}" = "$expected_manifest"
    # Each hash covers both parent edges, snapshot keys and release integrity.
    case "${lock%% *}" in
        "$old_lock") exit 0 ;;
        "$new_lock")
            if test "$mode" = reject; then
                exit 44
            fi
            test "$mode" = accept
            exit 0 ;;
        *) exit 1 ;;
    esac
fi
test -f /input/main.py
test ! -w /input/main.py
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
