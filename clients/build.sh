#!/usr/bin/env bash
# Generates the API clients from internal/api/openapi.yaml and packages them
# (ADR 0095): a Go module zip with its go.mod, an npm tarball, and a Python
# wheel and source distribution, in clients/dist. The generated code is not in
# the repository; a release attaches these files.
#
# It needs the go command, npm and uv, and downloads what clients/ pins from
# the Go module proxy, npm and PyPI. Run it with `make clients`.
#
# usage: build.sh OAPI_CODEGEN VERSION
set -euo pipefail

oapi_codegen=$1 version=$2

cd "$(dirname "$0")"
spec=$PWD/../internal/api/openapi.yaml
dist=$PWD/dist
stage=$dist/stage
rm -rf "$dist"
mkdir -p "$stage"

contract=$(sed -n 's/^  version: //p' "$spec" | head -n 1)
# The same commit gives the same files.
SOURCE_DATE_EPOCH=${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}
export SOURCE_DATE_EPOCH

echo "clients: Go"
mkdir "$stage/go"
cp go/go.mod go/go.sum go/doc.go go/README.md go/oapi-codegen.yaml go/overlay.yaml ../LICENSE "$stage/go"
(
	cd "$stage/go"
	"$oapi_codegen" -config oapi-codegen.yaml "$spec"
	rm oapi-codegen.yaml overlay.yaml
	GOWORK=off go vet ./...
	# Vet reads no more of the module graph than this module needs. Whoever
	# requires it reads the rest, which the end-to-end test does offline.
	GOWORK=off go mod graph >/dev/null
)
(cd .. && go run ./internal/tools/modzip -dir "$stage/go" -version "v$version" -out "$dist/stowhouse-client-go_$version")

echo "clients: TypeScript"
npm ci --prefix typescript --ignore-scripts --no-audit --no-fund --loglevel=error
mkdir "$stage/typescript"
cp typescript/package.json typescript/index.js typescript/index.d.ts typescript/README.md ../LICENSE "$stage/typescript"
typescript/node_modules/.bin/openapi-typescript "$spec" --output "$stage/typescript/schema.d.ts"
(
	cd "$stage/typescript"
	npm pkg set "version=$version" "stowhouse.contract=$contract"
	npm pkg delete devDependencies
	npm pack --silent --ignore-scripts --pack-destination "$dist"
)

echo "clients: Python"
uv venv --quiet --clear python/.venv
uv pip install --quiet --python python/.venv/bin/python --require-hashes --no-deps -r python/requirements.txt
mkdir "$stage/python"
cp python/README.md ../LICENSE "$stage/python"
sed "s/^version = .*/version = \"$version\"/" python/pyproject.toml >"$stage/python/pyproject.toml"
python/.venv/bin/python python/generate.py "$spec" python/generator.yaml "$stage/python/stowhouse_client"
# The cache of the formatter the generator runs is no part of the package.
rm -rf "$stage/python/stowhouse_client/.ruff_cache"
touch "$stage/python/stowhouse_client/py.typed"
uv build --quiet --no-progress --out-dir "$dist" "$stage/python"
rm -f "$dist/.gitignore"

rm -rf "$stage"
# What they were made from: the end-to-end test refuses clients of another
# document.
git hash-object "$spec" >"$dist/.openapi-hash"
ls -l "$dist"
