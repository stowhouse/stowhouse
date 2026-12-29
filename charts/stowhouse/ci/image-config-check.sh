#!/usr/bin/env bash
# Renders the chart's stowhouse config for each image reference the chart
# must handle and validates it with the binary that image would run:
# a legacy binary (built from the last release before file_definitions_enabled)
# for legacy references, the binary built from this tree for current ones.
# A reference whose config cannot be valid must fail the render instead.
#
# usage: image-config-check.sh HELM CHART OUT_DIR CURRENT_BIN [LEGACY_BIN]
set -euo pipefail

helm=$1 chart=$2 out=$3 current_bin=$4 legacy_bin=${5:-}

mkdir -p "$out"
tokens="$(cd "$out" && pwd)/tokens.yaml"
printf 'tokens: []\n' >"$tokens"
digest="sha256:$(printf '%064d' 0)"

# Value sets: file-defined repositories (the chart default), and a fresh
# Terraform-only install (file definitions off).
base_default=(-f "$chart/values.yaml")
base_terraform=(-f "$chart/examples/production.yaml" -f "$chart/examples/ui.yaml"
	--set 'networkPolicy.egress.oidc.cidrs={203.0.113.0/24}'
	-f "$chart/examples/terraform.yaml")

# render NAME EXPECT BASE [helm args...], where BASE is default or terraform.
# EXPECT is legacy (key omitted, legacy binary), current (key present, current
# binary) or refused (render fails: the image cannot read the Terraform values).
render() {
	local name=$1 expect=$2 base=$3
	shift 3
	local base_args
	case $base in
	default) base_args=("${base_default[@]}") ;;
	terraform) base_args=("${base_terraform[@]}") ;;
	*) echo "image-config-check: unknown base $base" >&2; return 1 ;;
	esac
	local cm="$out/image-$name-configmap.yaml" cfg="$out/image-$name-stowhouse.yaml" err="$out/image-$name.err"

	if [ "$expect" = refused ]; then
		if "$helm" template stowhouse "$chart" "${base_args[@]}" "$@" \
			--set "config.auth.tokens_file=$tokens" --show-only templates/configmap.yaml >/dev/null 2>"$err"; then
			echo "image-config-check: $name: render succeeded, want a refusal" >&2
			return 1
		fi
		grep -q 'needs a Stowhouse image newer than 0.6.0' "$err" || {
			echo "image-config-check: $name: refused for the wrong reason:" >&2
			cat "$err" >&2
			return 1
		}
		echo "image-config-check: $name: refused"
		return 0
	fi

	"$helm" template stowhouse "$chart" "${base_args[@]}" "$@" \
		--set "config.auth.tokens_file=$tokens" --show-only templates/configmap.yaml >"$cm"
	awk '/^  stowhouse.yaml: \|$/ { f = 1; next } f && /^    / { sub(/^    /, ""); print; next } f { exit }' "$cm" >"$cfg"
	test -s "$cfg"

	local bin
	if [ "$expect" = legacy ]; then
		if grep -q '^file_definitions_enabled:' "$cfg"; then
			echo "image-config-check: $name: legacy config has file_definitions_enabled" >&2
			return 1
		fi
		if [ -n "$legacy_bin" ]; then
			"$legacy_bin" check-config -config "$cfg" >/dev/null
		fi
		echo "image-config-check: $name: $expect, valid"
		return 0
	else
		grep -q '^file_definitions_enabled:' "$cfg" || {
			echo "image-config-check: $name: current config lacks file_definitions_enabled" >&2
			return 1
		}
		bin=$current_bin
	fi
	"$bin" check-config -config "$cfg" >/dev/null
	echo "image-config-check: $name: $expect, valid"
}

# The default image is the chart's appVersion: a current release.
render default-image current default
render production-image-terraform current terraform
render legacy-image-terraform refused terraform --set image.tag=0.6.0 --set image.digest= --set image.requireDigest=false

# A modern release tag.
render semver-legacy legacy default --set image.tag=0.6.0
render semver-modern current default --set image.tag=0.7.0
render semver-modern-terraform current terraform --set image.tag=0.7.0

# runtime_repositories.credential_env is newer than the legacy release too.
render default-image-credential-env current default --set 'config.runtime_repositories.credential_env={NPM_UPSTREAM_TOKEN}'
render legacy-image-credential-env refused default --set image.tag=0.6.0 --set 'config.runtime_repositories.credential_env={NPM_UPSTREAM_TOKEN}'
render semver-modern-credential-env current default --set image.tag=0.7.0 --set 'config.runtime_repositories.credential_env={NPM_UPSTREAM_TOKEN}'

# A modern digest with the default tag: the digest selects the binary.
render digest-default-tag current default --set "image.digest=$digest"
render digest-default-tag-terraform current terraform --set image.tag= --set "image.digest=$digest"

# A digest that pins a legacy release, by tag or by override.
render digest-legacy-tag legacy default --set image.tag=0.6.0 --set "image.digest=$digest"
render digest-legacy-override legacy default --set image.configSchema=legacy --set "image.digest=$digest"
render digest-legacy-override-terraform refused terraform --set image.configSchema=legacy --set "image.digest=$digest"

# An opaque alias is read as current unless the values say it is legacy.
render alias-current current default --set image.tag=stable
render alias-legacy legacy default --set image.tag=stable --set image.configSchema=legacy
render alias-legacy-terraform refused terraform --set image.tag=stable --set image.configSchema=legacy
