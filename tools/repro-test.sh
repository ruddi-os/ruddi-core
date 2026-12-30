#!/bin/sh
# The same source must give the same tarball, whoever builds it and wherever
# the source lies: then anybody can check that a release contains what the
# source says. Builds the last commit twice, in two directories, with
# separate copies of Cargo's downloads, and compares.
# Takes two full builds. Usage: tools/repro-test.sh rpi1|rpi2|rpi3-5
set -eu

cd "$(dirname "$0")/.."
build="${1:?usage: tools/repro-test.sh rpi1|rpi2|rpi3-5}"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cargo fetch --locked
home=${CARGO_HOME:-$HOME/.cargo}

for dir in one another/place; do
    mkdir -p "$work/$dir/cargo"
    git clone --quiet . "$work/$dir/source"
    cp -r "$home/registry" "$work/$dir/cargo/registry"
    CARGO_HOME="$work/$dir/cargo" sh "$work/$dir/source/tools/package.sh" "$build"
    mv "$work/$dir/source/dist/out" "$work/$dir/out"
    rm -rf "$work/$dir/source" "$work/$dir/cargo"
done

if diff -r "$work/one/out" "$work/another/place/out"; then
    echo "repro-test: both builds are the same"
else
    echo "repro-test: the builds differ" >&2
    exit 1
fi
