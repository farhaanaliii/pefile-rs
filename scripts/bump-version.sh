#!/bin/sh
set -eu

version="${1:?usage: scripts/bump-version.sh <version> e.g. 0.1.0-beta.1}"

case "$version" in
  *[!0-9A-Za-z.-]*)
    echo "invalid version: $version" >&2
    exit 1
    ;;
esac

pep440=$(printf '%s' "$version" | sed -E 's/-beta\.([0-9]+)$/b\1/; s/-rc\.([0-9]+)$/rc\1/; s/-alpha\.([0-9]+)$/a\1/')

sed -i -E "s/^version = \".*\"/version = \"$version\"/" Cargo.toml
sed -i -E "s/^version = \".*\"/version = \"$pep440\"/" pyproject.toml
sed -i -E "s/module.add\(\"__version__\", \".*\"\)/module.add(\"__version__\", \"$version\")/" src/lib.rs

echo "Cargo.toml and src/lib.rs: $version"
echo "pyproject.toml (PEP 440): $pep440"
