GO       ?= go
FUZZTIME ?= 20s
BIN      := dist/stowhouse

# Tool versions. Pinned here, installed into ./bin by `make tools` with
# `go install`, so every build and CI run uses binaries resolved through the Go
# module proxy and checksum database rather than third-party GitHub Actions.
# Bump only to releases at least two weeks old (ADR 0006).
GOLANGCI_LINT_VERSION ?= v2.15.0
GORELEASER_VERSION    ?= v2.19.0
COSIGN_VERSION        ?= v3.1.4
SYFT_VERSION          ?= v1.56.0
GOVULNCHECK_VERSION   ?= v1.9.0
HELM_VERSION          ?= v4.3.1
KUBECONFORM_VERSION   ?= v0.8.0
# The OCI real clients of the e2e tests (ADR 0005, as amended for OCI):
# crane, oras and skopeo here, helm and cosign above. containerd's client is
# a library, pinned in test/containerd/go.mod.
CRANE_VERSION         ?= v0.22.1
ORAS_VERSION          ?= v1.3.6
SKOPEO_VERSION        ?= v1.25.2
# notation signs and verifies in the Notary Project signature test (ADR
# 0056). It is the release of the notation-go version go.mod requires.
NOTATION_VERSION      ?= v1.3.2
# The generator of the Go API client (ADR 0095). Those of the other two are
# pinned in clients/typescript/package-lock.json and
# clients/python/requirements.txt.
OAPI_CODEGEN_VERSION  ?= v2.9.0
# The real scanners of the weekly online scan test (ADR 0042), installed by
# tools-scan only, since the pull-request gate never runs them.
TRIVY_VERSION         ?= v0.77.0
GRYPE_VERSION         ?= v0.122.1
# The terraform CLI of the Terraform acceptance test (ADR 0046 as amended),
# installed by tools-terraform only: the pull-request gate never runs it.
# Its module cannot be built with `go install` (its go.mod has replace
# directives), so it is downloaded as a release archive, from
# releases.hashicorp.com, and checked against the SHA-256 pinned here for
# the platform (from terraform_<version>_SHA256SUMS). A bump replaces the
# version and all four sums.
TERRAFORM_VERSION     ?= 1.17.2
TERRAFORM_SHA256_linux_amd64  := e6f16b2f0b137ee5729caa8c4e79a3bae4ee261acd198a1fcfa8584a6296605b
TERRAFORM_SHA256_linux_arm64  := 858e08c181a76b6b223e8c767a8e983922eebe2d062db949a2de66ce040c368c
TERRAFORM_SHA256_darwin_amd64 := 66b472dcc36cf770d83757ed4d002c476174842c05c68637b40a7e99519cf3e1
TERRAFORM_SHA256_darwin_arm64 := da0c7ef278a911347862758e7573a5907365e66485c2637cf5c217c5e227992e
# micromamba is the conda client of the e2e test (ADR 0092), installed by
# tools-conda. It is C++, so it is the release binary of
# mamba-org/micromamba-releases on GitHub, checked against the SHA-256 pinned
# here (from the release's .sha256 files), as terraform is.
MICROMAMBA_VERSION    ?= 2.5.0-2
MICROMAMBA_linux_amd64  := linux-64:c04571cfb0750e5432d530a3068b8fcd232ebed3133358e056e59a90b9852b00
MICROMAMBA_linux_arm64  := linux-aarch64:a64db0d7a82107c8d64357cf035fb8f9dbbe2fc48f48b302cbc8ba1590974e20
MICROMAMBA_darwin_amd64 := osx-64:d6542ddf80e0b81b8538f811dd64ad5804373206bc0128cbc4a8833efe67547b
MICROMAMBA_darwin_arm64 := osx-arm64:22953898e3cfd63c680d696a204c7858ce7f10a10c271bda7e6defd63370ee41
# The apk of the e2e test (ADR 0118), installed by tools-apk on Linux: the one
# of this Alpine image (3.22.2, which has apk-tools 2.14), pinned by digest.
# Another image can be given to try its apk, such as that of 3.23 with
# apk-tools 3: make tools-apk APK_IMAGE=registry-1.docker.io/library/alpine:3.23
# The registry by its own name: crane takes docker.io for index.docker.io,
# which the proxy of the CI runners refuses.
APK_IMAGE             ?= registry-1.docker.io/library/alpine@sha256:4b7ce07002c69e8f3d704a9c5d6fd3053be500b7f1c69fc0d80990c2ad8dd412
# The .NET SDK of the NuGet tests (ADR 0073), installed by tools-dotnet: an
# archive from builds.dotnet.microsoft.com, checked against the SHA-512 pinned
# here for the platform (from release-notes/<channel>/releases.json in
# github.com/dotnet/core). A bump replaces the version and all four sums.
DOTNET_VERSION        ?= 8.0.134
DOTNET_SHA512_linux_amd64  := a7e10581123a8fc79bfa807f20cddec4ab1d190b1f7ee64dc690d0358cd3515d33462e54e109b5b9f55f6fbb75d16a54d01d7d35d25465f97765b86c48d79796
DOTNET_SHA512_linux_arm64  := a2598dbd6b207eaaed8bb1f4a546f3f405285606ba2301c6ee75b9dda08e0789bee51a20a3bb94d87f7a6e191e7e0b4932589df4d6c91709485932a75bf9fa66
DOTNET_SHA512_darwin_amd64 := 379528394da206d7832b7bef1f226037df0c34ce612f3705ca603f72ef9f6e0bb2be3f59ad426bfe7b4ed598c12273c86e2ce8af10fefbd97029da7b834bf778
DOTNET_SHA512_darwin_arm64 := cda1f7fd86ea0deb76bc7c36f9a95a5d76fade3d76138e4fec57dd912d31ae236580ce32afd7a899b8d281005b2ab150ff2f842979420372a8a9c9a34ba194a8
# The Dart SDK of the pub tests (ADR 0150), installed by tools-dart: an archive
# from storage.googleapis.com/dart-archive, checked against the SHA-256 pinned
# here (the .sha256sum file beside each archive). A bump replaces the version
# and all four sums.
DART_VERSION        ?= 3.14.3
DART_SHA256_linux_amd64  := 648ebde962aab334099dcb5f9bbbce7c58e7b89a343ae8b28290c9723bfabe02
DART_SHA256_linux_arm64  := d461797668f5445d28ef31f2d500ad851498ddef75a180cb3deca5e7a2df6e9a
DART_SHA256_darwin_amd64 := 13bc4393aa43429b98ba55aad0733bd4d71f2229d3e5db4b9c00988d312e62f5
DART_SHA256_darwin_arm64 := 882db27e5f76ab2f7a40dee36884543bd6a5a26bf85d355387ff25ab74ee7844

TOOLS_DIR     := $(CURDIR)/bin
GOLANGCI_LINT := $(TOOLS_DIR)/golangci-lint
GORELEASER    := $(TOOLS_DIR)/goreleaser
COSIGN        := $(TOOLS_DIR)/cosign
SYFT          := $(TOOLS_DIR)/syft
HELM          := $(TOOLS_DIR)/helm
KUBECONFORM   := $(TOOLS_DIR)/kubeconform
CRANE         := $(TOOLS_DIR)/crane
ORAS          := $(TOOLS_DIR)/oras
SKOPEO        := $(TOOLS_DIR)/skopeo
NOTATION      := $(TOOLS_DIR)/notation
OAPI_CODEGEN  := $(TOOLS_DIR)/oapi-codegen
TRIVY         := $(TOOLS_DIR)/trivy
GRYPE         := $(TOOLS_DIR)/grype
TERRAFORM     := $(TOOLS_DIR)/terraform
MICROMAMBA    := $(TOOLS_DIR)/micromamba-$(MICROMAMBA_VERSION)
DOTNET        := $(TOOLS_DIR)/dotnet
DART          := $(TOOLS_DIR)/dart

# install-tool,<binary>,<module path>,<version>[,<environment>]: (re)install
# when the version stamp for that binary is missing, so a version bump here
# rebuilds it. The optional environment (VAR=value ...) prefixes go install.
define install-tool
$(TOOLS_DIR)/.$(1)-$(3):
	@mkdir -p $(TOOLS_DIR)
	$(4) GOBIN=$(TOOLS_DIR) $(GO) install $(2)@$(3)
	@rm -f $(TOOLS_DIR)/.$(1)-* && touch $$@
$(TOOLS_DIR)/$(1): $(TOOLS_DIR)/.$(1)-$(3)
endef

$(eval $(call install-tool,golangci-lint,github.com/golangci/golangci-lint/v2/cmd/golangci-lint,$(GOLANGCI_LINT_VERSION)))
$(eval $(call install-tool,goreleaser,github.com/goreleaser/goreleaser/v2,$(GORELEASER_VERSION)))
$(eval $(call install-tool,cosign,github.com/sigstore/cosign/v3/cmd/cosign,$(COSIGN_VERSION)))
$(eval $(call install-tool,syft,github.com/anchore/syft/cmd/syft,$(SYFT_VERSION)))
$(eval $(call install-tool,helm,helm.sh/helm/v4/cmd/helm,$(HELM_VERSION)))
$(eval $(call install-tool,kubeconform,github.com/yannh/kubeconform/cmd/kubeconform,$(KUBECONFORM_VERSION)))
$(eval $(call install-tool,crane,github.com/google/go-containerregistry/cmd/crane,$(CRANE_VERSION)))
$(eval $(call install-tool,oras,oras.land/oras/cmd/oras,$(ORAS_VERSION)))
$(eval $(call install-tool,notation,github.com/notaryproject/notation/cmd/notation,$(NOTATION_VERSION)))
$(eval $(call install-tool,oapi-codegen,github.com/oapi-codegen/oapi-codegen/v2/cmd/oapi-codegen,$(OAPI_CODEGEN_VERSION)))
# skopeo builds without cgo only with containers_image_openpgp, which swaps
# gpgme (cgo) for a pure-Go OpenPGP; with no tags the build fails.
$(eval $(call install-tool,skopeo,go.podman.io/skopeo/cmd/skopeo,$(SKOPEO_VERSION),CGO_ENABLED=0 GOFLAGS=-tags=containers_image_openpgp))
$(eval $(call install-tool,trivy,github.com/aquasecurity/trivy/cmd/trivy,$(TRIVY_VERSION),CGO_ENABLED=0))
$(eval $(call install-tool,grype,github.com/anchore/grype/cmd/grype,$(GRYPE_VERSION),CGO_ENABLED=0))

# terraform: download the release archive for this platform, refuse it
# unless its SHA-256 is the pinned one, and unpack the one binary (with
# unzip, or python3 where a runner has none). The archive stays in ./bin
# beside it, under its versioned name.
TERRAFORM_PLATFORM := $(shell $(GO) env GOOS)_$(shell $(GO) env GOARCH)
TERRAFORM_SHA256   := $(TERRAFORM_SHA256_$(TERRAFORM_PLATFORM))
TERRAFORM_ZIP      := $(TOOLS_DIR)/terraform_$(TERRAFORM_VERSION)_$(TERRAFORM_PLATFORM).zip
$(TOOLS_DIR)/.terraform-$(TERRAFORM_VERSION):
	@mkdir -p $(TOOLS_DIR)
	@test -n "$(TERRAFORM_SHA256)" || { echo "no pinned terraform checksum for $(TERRAFORM_PLATFORM)" >&2; exit 1; }
	curl -fsSL --retry 3 --retry-all-errors -o $(TERRAFORM_ZIP) https://releases.hashicorp.com/terraform/$(TERRAFORM_VERSION)/$(notdir $(TERRAFORM_ZIP))
	@got=$$( (sha256sum $(TERRAFORM_ZIP) 2>/dev/null || shasum -a 256 $(TERRAFORM_ZIP)) | cut -d' ' -f1); \
	if [ "$$got" != "$(TERRAFORM_SHA256)" ]; then \
		echo "$(TERRAFORM_ZIP): sha256 is $$got, want $(TERRAFORM_SHA256)" >&2; exit 1; \
	fi
	@if command -v unzip >/dev/null 2>&1; then unzip -q -o $(TERRAFORM_ZIP) terraform -d $(TOOLS_DIR); \
	else python3 -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract("terraform", sys.argv[2])' $(TERRAFORM_ZIP) $(TOOLS_DIR); fi
	@chmod +x $(TOOLS_DIR)/terraform
	@rm -f $(TOOLS_DIR)/.terraform-* && touch $@
$(TERRAFORM): $(TOOLS_DIR)/.terraform-$(TERRAFORM_VERSION)

# micromamba: download the binary for this platform, and give it its name
# only if its SHA-256 is the pinned one. tools-conda links bin/micromamba to
# it.
MICROMAMBA_PIN    := $(subst :, ,$(MICROMAMBA_$(TERRAFORM_PLATFORM)))
MICROMAMBA_ASSET  := micromamba-$(firstword $(MICROMAMBA_PIN))
MICROMAMBA_SHA256 := $(lastword $(MICROMAMBA_PIN))
$(MICROMAMBA):
	@mkdir -p $(TOOLS_DIR)
	@test -n "$(MICROMAMBA_SHA256)" || { echo "no pinned micromamba checksum for $(TERRAFORM_PLATFORM)" >&2; exit 1; }
	curl -fsSL --retry 3 --retry-all-errors -o $@.download https://github.com/mamba-org/micromamba-releases/releases/download/$(MICROMAMBA_VERSION)/$(MICROMAMBA_ASSET)
	@got=$$( (sha256sum $@.download 2>/dev/null || shasum -a 256 $@.download) | cut -d' ' -f1); \
	if [ "$$got" != "$(MICROMAMBA_SHA256)" ]; then \
		echo "$(MICROMAMBA_ASSET): sha256 is $$got, want $(MICROMAMBA_SHA256)" >&2; exit 1; \
	fi
	@chmod +x $@.download && mv $@.download $@

# apk: the libraries and the binary of the image, in ./bin/apk-root, and
# ./bin/apk, a script that runs it with the image's own loader, so that it
# needs neither musl nor a chroot. Made again whenever it is asked for: the
# image is a variable.
.PHONY: tools-apk
tools-apk: $(CRANE) ## Install the apk the Alpine end-to-end test runs when it is there (Linux)
	rm -rf $(TOOLS_DIR)/apk-root && mkdir -p $(TOOLS_DIR)/apk-root
	$(CRANE) export --platform linux/$(shell $(GO) env GOARCH) $(APK_IMAGE) $(TOOLS_DIR)/apk-root.tar
	tar -xf $(TOOLS_DIR)/apk-root.tar -C $(TOOLS_DIR)/apk-root --no-same-owner lib usr/lib sbin/apk && rm $(TOOLS_DIR)/apk-root.tar
	@printf '#!/bin/sh\nr="$(TOOLS_DIR)/apk-root"\nexec "$$r"/lib/ld-musl-*.so.1 --library-path "$$r/lib:$$r/usr/lib" "$$r/sbin/apk" "$$@"\n' > $(TOOLS_DIR)/apk
	@chmod +x $(TOOLS_DIR)/apk && $(TOOLS_DIR)/apk --version

# dotnet: the SDK is a directory, ./bin/dotnet-sdk, and ./bin/dotnet a link to
# the command in it. The archive is over 200 MB and is not kept.
DOTNET_PLATFORM := $(shell $(GO) env GOOS)_$(shell $(GO) env GOARCH)
DOTNET_SHA512   := $(DOTNET_SHA512_$(DOTNET_PLATFORM))
DOTNET_RID      := $(subst darwin_,osx-,$(subst linux_,linux-,$(subst amd64,x64,$(DOTNET_PLATFORM))))
DOTNET_TAR      := $(TOOLS_DIR)/dotnet-sdk-$(DOTNET_VERSION)-$(DOTNET_RID).tar.gz
$(TOOLS_DIR)/.dotnet-$(DOTNET_VERSION):
	@mkdir -p $(TOOLS_DIR)
	@test -n "$(DOTNET_SHA512)" || { echo "no pinned dotnet checksum for $(DOTNET_PLATFORM)" >&2; exit 1; }
	curl -fsSL --retry 3 --retry-all-errors -o $(DOTNET_TAR) https://builds.dotnet.microsoft.com/dotnet/Sdk/$(DOTNET_VERSION)/$(notdir $(DOTNET_TAR))
	@got=$$( (sha512sum $(DOTNET_TAR) 2>/dev/null || shasum -a 512 $(DOTNET_TAR)) | cut -d' ' -f1); \
	if [ "$$got" != "$(DOTNET_SHA512)" ]; then \
		echo "$(DOTNET_TAR): sha512 is $$got, want $(DOTNET_SHA512)" >&2; exit 1; \
	fi
	@rm -rf $(TOOLS_DIR)/dotnet-sdk && mkdir $(TOOLS_DIR)/dotnet-sdk
	@tar -xzf $(DOTNET_TAR) -C $(TOOLS_DIR)/dotnet-sdk
	@ln -sf dotnet-sdk/dotnet $(DOTNET) && rm -f $(DOTNET_TAR)
	@rm -f $(TOOLS_DIR)/.dotnet-* && touch $@
$(DOTNET): $(TOOLS_DIR)/.dotnet-$(DOTNET_VERSION)

# dart: the SDK is a directory, ./bin/dart-sdk, and ./bin/dart a link to the
# command in it. The archive is about 200 MB and is not kept.
DART_PLATFORM := $(shell $(GO) env GOOS)_$(shell $(GO) env GOARCH)
DART_SHA256   := $(DART_SHA256_$(DART_PLATFORM))
DART_ZIP      := $(TOOLS_DIR)/dartsdk-$(subst darwin_,macos-,$(subst linux_,linux-,$(subst amd64,x64,$(DART_PLATFORM))))-release.zip
$(TOOLS_DIR)/.dart-$(DART_VERSION):
	@mkdir -p $(TOOLS_DIR)
	@test -n "$(DART_SHA256)" || { echo "no pinned dart checksum for $(DART_PLATFORM)" >&2; exit 1; }
	curl -fsSL --retry 3 --retry-all-errors -o $(DART_ZIP) https://storage.googleapis.com/dart-archive/channels/stable/release/$(DART_VERSION)/sdk/$(notdir $(DART_ZIP))
	@got=$$( (sha256sum $(DART_ZIP) 2>/dev/null || shasum -a 256 $(DART_ZIP)) | cut -d' ' -f1); \
	if [ "$$got" != "$(DART_SHA256)" ]; then \
		echo "$(DART_ZIP): sha256 is $$got, want $(DART_SHA256)" >&2; exit 1; \
	fi
	@rm -rf $(TOOLS_DIR)/dart-sdk
	@unzip -q $(DART_ZIP) -d $(TOOLS_DIR)
	@ln -sf dart-sdk/bin/dart $(DART) && rm -f $(DART_ZIP)
	@rm -f $(TOOLS_DIR)/.dart-* && touch $@
$(DART): $(TOOLS_DIR)/.dart-$(DART_VERSION)

# Helm chart checks. Each values set is rendered and validated: "default" is
# the chart's values.yaml, the others are the examples, "full" adds the
# optional objects the examples leave off (Ingress, HPA, the Kubernetes
# issuer volume), and "ui" layers examples/ui.yaml (web UI, OIDC, runtime
# repositories) on production.yaml, with an OIDC egress rule so the
# NetworkPolicy's issuer rule is rendered.
CHART              := charts/stowhouse
CHART_OUT          := dist/chart
CHART_VALUE_SETS   := default production dev full ui ldap terraform tls
# The target Kubernetes version manifests are validated against.
CHART_KUBE_VERSION ?= 1.36.0
# kubeconform schemas, vendored under CHART_SCHEMA_DIR so chart-lint needs no
# network:
# Kubernetes (standalone-strict) from yannh/kubernetes-json-schema and CRDs
# (HTTPRoute, ServiceMonitor, PrometheusRule) from datreeio/CRDs-catalog, at
# the commits below.
# Each file is listed with its git blob hash (from the repository tree at that
# commit). chart-lint checks the vendored files against the list, and
# `make chart-schemas` downloads them again (needs network). After bumping
# CHART_KUBE_VERSION or a ref, or adding a kind to the chart, update the
# lists, run chart-schemas and commit the files. Override KUBECONFORM_SCHEMAS
# to validate against another location.
K8S_SCHEMA_REF     ?= 102361970337d65537d40141dc29b991b8e95786
CRD_SCHEMA_REF     ?= c86448cbf1a840ca62d119259864863897c8748a
CHART_SCHEMA_DIR   := $(CHART)/ci/schemas
K8S_SCHEMA_SUBDIR  := v$(CHART_KUBE_VERSION)-standalone-strict
# <file>:<git blob sha1>, under K8S_SCHEMA_SUBDIR in the Kubernetes repository.
CHART_K8S_SCHEMAS := \
	configmap-v1.json:fd830aaa1fc2abb89c7cffcb3aac1d56fe590758 \
	deployment-apps-v1.json:d189e15dd38d27ec4268c758275e6b569fba9ece \
	horizontalpodautoscaler-autoscaling-v2.json:c716a0d07e94880250e329ac275d8fedd6cb8f07 \
	ingress-networking-v1.json:3cebb48f5a1c6ee9a9f669bac2a826d8c1b14d75 \
	networkpolicy-networking-v1.json:7154b244dde8668c3106e43d1ba170c3c6931b13 \
	persistentvolumeclaim-v1.json:05b1ed470855ede097cf890b07cefc9608a96096 \
	poddisruptionbudget-policy-v1.json:4c3b7ca3563edb38497b11f566b5915d6494132d \
	secret-v1.json:ba7e49724f89870f40ff700df5bf5f2d6247c30e \
	service-v1.json:328480b7166fa46fd6801e92d9959eb318729ad0 \
	serviceaccount-v1.json:a1bb36e20d31ebb51ffb1070dc102d039b591290
# <group>/<file>:<git blob sha1> in the CRDs catalog.
CHART_CRD_SCHEMAS := \
	gateway.networking.k8s.io/httproute_v1.json:9b311883c10769e71fc273767dde0f1a1742489f \
	monitoring.coreos.com/prometheusrule_v1.json:9b2828ac04611045b0a6cfbb787ecea3150cfe1d \
	monitoring.coreos.com/servicemonitor_v1.json:c150ed232bc93a6a2d09df81443e762f574cc874
KUBECONFORM_SCHEMAS ?= \
	-schema-location '$(CHART_SCHEMA_DIR)/{{.NormalizedKubernetesVersion}}-standalone{{.StrictSuffix}}/{{.ResourceKind}}{{.KindSuffix}}.json' \
	-schema-location '$(CHART_SCHEMA_DIR)/crds/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
# Every vendored schema as <url>,<path>,<git blob sha1>.
chart-schema-name = $(firstword $(subst :, ,$(1)))
chart-schema-sha  = $(lastword $(subst :, ,$(1)))
CHART_SCHEMAS := \
	$(foreach e,$(CHART_K8S_SCHEMAS),https://raw.githubusercontent.com/yannh/kubernetes-json-schema/$(K8S_SCHEMA_REF)/$(K8S_SCHEMA_SUBDIR)/$(call chart-schema-name,$(e)),$(CHART_SCHEMA_DIR)/$(K8S_SCHEMA_SUBDIR)/$(call chart-schema-name,$(e)),$(call chart-schema-sha,$(e))) \
	$(foreach e,$(CHART_CRD_SCHEMAS),https://raw.githubusercontent.com/datreeio/CRDs-catalog/$(CRD_SCHEMA_REF)/$(call chart-schema-name,$(e)),$(CHART_SCHEMA_DIR)/crds/$(call chart-schema-name,$(e)),$(call chart-schema-sha,$(e)))
chart-values = $(if $(filter default,$(1)),,$(if $(filter full,$(1)),-f $(CHART)/examples/production.yaml --set ingress.enabled=true --set autoscaling.enabled=true --set kubernetesIssuer.enabled=true,$(if $(filter ui terraform,$(1)),-f $(CHART)/examples/production.yaml -f $(CHART)/examples/ui.yaml --set 'networkPolicy.egress.oidc.cidrs={203.0.113.0/24}' $(if $(filter terraform,$(1)),-f $(CHART)/examples/terraform.yaml --set image.tag=chart-config-test),$(if $(filter ldap tls,$(1)),-f $(CHART)/examples/production.yaml) -f $(CHART)/examples/$(1).yaml $(if $(filter tls,$(1)),--set image.tag=chart-config-test))))

.PHONY: build build-fips test-fips e2e-fips clients tools-clients test cover e2e e2e-terraform oci-conformance fuzz vet lint vuln check sigstore-trusted-root tools tools-lint tools-release tools-chart tools-oci tools-scan tools-terraform tools-dotnet tools-dart tools-conda tools-mcp chart-lint chart-test chart-schemas chart-config-check release-check release-snapshot release-build windows-check release release-publish clean clean-tools

build: ## Build the binary into dist/
	$(GO) build -trimpath -o $(BIN) ./cmd/stowhouse

# The FIPS 140-3 variant (ADR 0124, docs/fips.md): the same source, linked with
# a frozen version of the Go Cryptographic Module and with FIPS 140-3 mode on
# by default. The version is pinned with its hash, not by an alias
# ("certified", "inprocess") that moves with the Go release, nor as v1.26.0,
# of which Go 1.27.4 had an earlier iteration: a toolchain that lacks this very
# snapshot fails the build. The go command checks the snapshot against
# GOROOT/lib/fips140/fips140.sum when it unpacks it.
FIPS_MODULE ?= v1.26.0-cd900eea
FIPS_BIN    := dist/stowhouse-fips
FIPS_ENV    := CGO_ENABLED=0 GOFIPS140=$(FIPS_MODULE)

FIPS_SAYS   := grep -F 'FIPS 140-3 mode on, Go Cryptographic Module $(FIPS_MODULE)'

build-fips: ## Build the FIPS 140-3 variant into dist/, and check that it says so
	$(FIPS_ENV) $(GO) build -trimpath -ldflags='-s -w' -o $(FIPS_BIN) ./cmd/stowhouse
	$(FIPS_BIN) version | $(FIPS_SAYS)

# What test-fips runs: the packages that sign, verify, encrypt, authenticate or
# speak TLS, and the server that joins them. bundle is not among them, for the
# time it takes: its signatures are run below.
FIPS_PACKAGES := ./cmd/stowhouse $(addprefix ./internal/,apksign auth blob cloudauth cloudtoken ldap mfa notation oidc pgp replication server session sigstore users webhook)
# Of these, what runs once more with fips140=only, where the standard library
# refuses an algorithm outside the module (not one that a dependency brings,
# such as argon2id). Left out, because they use such an algorithm throughout:
#   cmd/stowhouse, server, replication
#                          every stored file gets a SHA-1, for npm and search
#   apksign                Alpine signs indexes over SHA-1
#   pgp                    the fingerprint of an OpenPGP key is a SHA-1
#   session, users         argon2id, and TOTP
FIPS_ONLY_PACKAGES := $(addprefix ./internal/,auth blob cloudauth cloudtoken ldap mfa notation oidc sigstore webhook)
# The tests of those packages that cannot pass with fips140=only:
FIPS_ONLY_SKIP := TestParsePublicKey$$ # sigstore: makes an RSA key that is too short, to see it refused
FIPS_ONLY_SKIP += TestAzure TestCloud TestMoveMarker$$ # blob: Azure takes an MD5 with each upload
FIPS_ONLY_SKIP += TestS3WrongCredentialsRejected$$ # blob: the test's secret key is shorter than any real one
FIPS_ONLY_SKIP += TestS3UserAgent$$ TestSigV4SessionToken$$ # blob: the same
FIPS_ONLY_SKIP += TestCodeRFC TestMatch$$ # mfa: TOTP is HMAC-SHA-1
# Of bundle and replication nearly every test publishes a file, and so needs a
# SHA-1. These are the ones of their signatures (Ed25519) that do not.
FIPS_ONLY_SIGNATURES := TestKeys$$ TestParseSignatures$$ TestSignStatement$$ TestOpenSignatureRefusals$$ TestSignerFromEnv$$ TestLoadVerifier$$
fips-pattern = ^($(subst $(eval ) ,|,$(strip $(1))))

# The mode is set with -exec, for the tests alone: the go command reads GODEBUG
# too. GOFLAGS is emptied because tests find their fixtures by the source's
# path, which the -trimpath of CI's checks job removes; the binary is built the
# same way here so that nothing is compiled twice.
FIPS_TEST := $(FIPS_ENV) GOFLAGS= $(GO)
test-fips: ## Tests of the FIPS 140-3 variant: with the mode on, then with fips140=only
	$(FIPS_TEST) build -o $(FIPS_BIN)-test ./cmd/stowhouse
	$(FIPS_BIN)-test version | $(FIPS_SAYS)
	$(FIPS_TEST) test -count=1 $(FIPS_PACKAGES)
	$(FIPS_TEST) test -count=1 -exec 'env GODEBUG=fips140=only' -skip '$(call fips-pattern,$(FIPS_ONLY_SKIP))' $(FIPS_ONLY_PACKAGES)
	$(FIPS_TEST) test -count=1 -exec 'env GODEBUG=fips140=only' -run '$(call fips-pattern,$(FIPS_ONLY_SIGNATURES))' ./internal/bundle ./internal/replication

# The API clients (ADR 0095): generated from internal/api/openapi.yaml and
# packaged into clients/dist, and not committed. Needs npm and uv, and the
# network for what clients/ pins. The end-to-end test of the clients runs what
# this made, and skips when it has not been run.
CLIENTS_VERSION ?= 0.0.0-dev.0
clients: $(OAPI_CODEGEN) ## Generate and package the Go, TypeScript and Python API clients into clients/dist
	clients/build.sh $(OAPI_CODEGEN) $(CLIENTS_VERSION)

test: ## Unit tests with the race detector
	$(GO) test -race -count=1 ./...

# cover runs the unit tests as test does, with a coverage profile, and prints
# each package's statement coverage and the total. It reports; it gates nothing.
COVERPROFILE ?= dist/coverage.out

cover: ## Unit tests with the race detector and a coverage report
	@mkdir -p $(dir $(COVERPROFILE))
	$(GO) test -race -count=1 -covermode=atomic -coverprofile=$(COVERPROFILE) ./...
	$(GO) tool cover -func=$(COVERPROFILE) | tail -n 1

# The M1/M2 exit test (test/e2e, build tag e2e): real npm, uv, go and cargo installs
# through a booted server, and the M3 web UI test (OIDC sign-in, a remote added
# in the UI on one replica, npm installing through another). With STOWHOUSE_TEST_POSTGRES_DSN set it builds the
# binary and runs `stowhouse serve` on that database; without it, the server
# runs in-process on an in-memory metadata store. STOWHOUSE_E2E_ONLINE=1
# adds the variant that proxies the public registries. The OCI tests drive
# crane, oras, skopeo, helm, cosign and notation from ./bin (tools-oci) and
# containerd's client library (test/containerd, its own module), and run the
# pinned distribution-spec conformance suite (test/conformance, its own module).
# The NuGet test runs the dotnet in ./bin (make tools-dotnet), or on PATH,
# and the pub test the dart in ./bin (make tools-dart), or on PATH.
# The server is built while the tests compile. E2E_PARALLEL sets how many
# tests run at once (default: one per CPU); they mostly wait for clients and
# timers, so more can be faster where Postgres has the connections for it.
E2E_PARALLEL ?=
e2e: tools-oci ## Exit test: real npm, uv, go, cargo and OCI clients through a booted server
	@mkdir -p dist
	CGO_ENABLED=0 $(GO) build -o dist/stowhouse-e2e ./cmd/stowhouse & server=$$!; \
	$(GO) test -tags e2e -race -c -o dist/e2e.test ./test/e2e; tests=$$?; \
	wait $$server && exit $$tests
	cd test/e2e && PATH="$(TOOLS_DIR):$$PATH" STOWHOUSE_E2E_BINARY="$(CURDIR)/dist/stowhouse-e2e" \
		"$(CURDIR)/dist/e2e.test" -test.timeout=30m $(if $(E2E_PARALLEL),-test.parallel=$(E2E_PARALLEL)) -test.v

# The same tests against the FIPS 140-3 variant: the clients and the tests are
# the normal ones, only the server differs. Not in CI, where it would double the
# longest job; run it when FIPS_MODULE or the Go version changes.
e2e-fips: tools-oci build-fips ## The exit test against the FIPS 140-3 variant (needs STOWHOUSE_TEST_POSTGRES_DSN)
	@test -n "$$STOWHOUSE_TEST_POSTGRES_DSN" || { echo "e2e-fips: without STOWHOUSE_TEST_POSTGRES_DSN the tests do not run the binary" >&2; exit 1; }
	$(GO) test -tags e2e -race -c -o dist/e2e.test ./test/e2e
	cd test/e2e && PATH="$(TOOLS_DIR):$$PATH" STOWHOUSE_E2E_BINARY="$(CURDIR)/$(FIPS_BIN)" \
		"$(CURDIR)/dist/e2e.test" -test.timeout=30m $(if $(E2E_PARALLEL),-test.parallel=$(E2E_PARALLEL)) -test.v

# The Terraform acceptance test alone (ADR 0046 as amended, TF-3): the
# pinned terraform CLI applies examples/terraform/main.tf to a booted
# server with the provider built from TERRAFORM_PROVIDER_DIR, a checkout of
# stowhouse/terraform-provider-stowhouse, and then runs that checkout's own
# acceptance tests. `make e2e` skips it; terraform-acceptance.yml runs it.
TERRAFORM_PROVIDER_DIR ?= ../terraform-provider-stowhouse
e2e-terraform: tools-terraform ## Terraform acceptance test against a booted server (needs TERRAFORM_PROVIDER_DIR)
	PATH="$(TOOLS_DIR):$$PATH" STOWHOUSE_REQUIRE_TERRAFORM=1 STOWHOUSE_E2E_TERRAFORM_PROVIDER_DIR=$(abspath $(TERRAFORM_PROVIDER_DIR)) $(GO) test -tags e2e -count=1 -timeout 30m -v -run '^TestTerraformProvider$$' ./test/e2e/

# The OCI distribution-spec conformance suite alone (also part of e2e):
# pull, push, content discovery and content management against a booted
# server's hosted repository and groups, and read-only through a proxy of
# another node. The suite is pinned by the tool line in
# test/conformance/go.mod; results.yaml, junit.xml and report.html (a
# read-only run's report.txt) land in OCI_CONFORMANCE_REPORTS.
OCI_CONFORMANCE_REPORTS ?= dist/oci-conformance
oci-conformance: ## The OCI distribution-spec conformance suite against a booted server
	STOWHOUSE_OCI_CONFORMANCE_REPORT_DIR=$(abspath $(OCI_CONFORMANCE_REPORTS)) $(GO) test -tags e2e -count=1 -timeout 10m -v -run '^TestOCI(Group|Proxy)?Conformance$$' ./test/e2e/

# `go test -list` prints each package's matching names followed by its "ok"
# line, so the awk pairs every Fuzz target with its package. Targets are
# discovered rather than listed here, so a new one cannot be left out. The
# list is captured first so that a build failure fails the target.
fuzz: ## Fuzz smoke: run every fuzz target in the module for $(FUZZTIME) each
	@set -e; \
	list=$$($(GO) test -list='^Fuzz' ./...); \
	targets=$$(printf '%s\n' "$$list" | awk '/^Fuzz/ { n[++c] = $$1 } /^ok / { for (i = 1; i <= c; i++) print $$2, n[i]; c = 0 }'); \
	if [ -z "$$targets" ]; then echo "fuzz: no fuzz targets found" >&2; exit 1; fi; \
	printf '%s\n' "$$targets" | while read -r pkg name; do \
		echo "fuzz: $$pkg $$name"; \
		$(GO) test -run='^$$' -fuzz="^$$name\$$" -fuzztime=$(FUZZTIME) "$$pkg" || exit 1; \
	done

vet:
	$(GO) vet -tags e2e ./...

lint: $(GOLANGCI_LINT)
	$(GOLANGCI_LINT) run

# Every module in the repo, not just the root: ./... stops at a nested go.mod,
# so test/conformance (and any later module) would otherwise never be scanned.
# The tool pattern scans what a module pins with tool lines (test/conformance
# has no package of its own). Each module is scanned even after one fails, so
# one run shows every finding.
vuln: ## Known-vulnerability scan of the dependency graph of every module
	@status=0; for mod in $$(git ls-files '*go.mod'); do \
		dir=$$(dirname $$mod); \
		echo "govulncheck: $$dir"; \
		$(GO) run golang.org/x/vuln/cmd/govulncheck@$(GOVULNCHECK_VERSION) -C $$dir ./... tool || status=1; \
	done; exit $$status

check: vet lint cover vuln ## Everything CI runs on a pull request (cover runs the unit tests; fuzzing is `make fuzz`, run weekly by fuzz.yml)

# The sigstore public-good trusted root embedded in the binary (ADR 0025),
# fetched through TUF and verified from the TUF root sigstore-go ships.
# Needs tuf-repo-cdn.sigstore.dev; run before a release and commit the file
# if it changed, so new Fulcio, Rekor and CT keys reach air-gapped installs.
SIGSTORE_TRUSTED_ROOT := internal/sigstore/trusted_root.json
sigstore-trusted-root: ## Refresh the embedded sigstore public-good trusted root (needs network)
	$(GO) run ./internal/sigstore/cmd/fetch-trusted-root -out $(SIGSTORE_TRUSTED_ROOT)

# Renders go to files rather than pipes so that a render failure fails the
# target under sh without pipefail. The vendored schemas are checked against
# their pinned hashes first, so kubeconform reads nothing but them.
chart-lint: $(HELM) $(KUBECONFORM) ## helm lint --strict, render and kubeconform every values set (offline)
	@set -e; mkdir -p $(CHART_OUT); \
	for s in $(CHART_SCHEMAS); do \
		path=$${s#*,}; sha=$${path#*,}; path=$${path%%,*}; \
		got=$$(git hash-object "$$path" 2>/dev/null || echo missing); \
		if [ "$$got" != "$$sha" ]; then echo "chart-lint: $$path: git blob $$got, want $$sha (run make chart-schemas)" >&2; exit 1; fi; \
	done; \
	$(foreach v,$(CHART_VALUE_SETS),\
	echo "chart-lint: $(v)"; \
	$(HELM) lint --strict $(CHART) $(call chart-values,$(v)); \
	$(HELM) template stowhouse $(CHART) --namespace stowhouse --kube-version $(CHART_KUBE_VERSION) $(call chart-values,$(v)) > $(CHART_OUT)/$(v).yaml; \
	$(KUBECONFORM) -strict -summary -kubernetes-version $(CHART_KUBE_VERSION) $(KUBECONFORM_SCHEMAS) $(CHART_OUT)/$(v).yaml;)

# The chart's rendered manifests checked semantically, which kubeconform's
# schema check cannot do (test/chart: NetworkPolicy ipBlock rules). It needs
# helm, so it carries the e2e build tag (keeping it out of `make test` and
# `make cover`, which run before helm is installed) and fails, not skips,
# when helm is missing.
chart-test: $(HELM) ## Render the chart and check NetworkPolicy ipBlocks the way the API server does
	STOWHOUSE_REQUIRE_CLIENTS=1 $(GO) test -tags e2e -count=1 ./test/chart/...

# Downloads the vendored kubeconform schemas from the pinned commits, keeping
# each only if its git blob hash is the listed one (a mismatch leaves the
# download beside it as <file>.download and fails). Needs network.
# The SPDX License List the licence rule embeds (ADR 0031). spdx-list
# downloads its JSON at this release tag and regenerates
# internal/licence/{licenses,exceptions}.txt; commit the result. Bump only to
# releases at least two weeks old.
SPDX_LIST_VERSION ?= 3.29.0
SPDX_LIST_URL     := https://raw.githubusercontent.com/spdx/license-list-data/v$(SPDX_LIST_VERSION)/json

.PHONY: spdx-list
spdx-list: ## Regenerate the embedded SPDX licence list for SPDX_LIST_VERSION (network)
	@mkdir -p dist/spdx
	curl -sSfL -o dist/spdx/licenses.json $(SPDX_LIST_URL)/licenses.json
	curl -sSfL -o dist/spdx/exceptions.json $(SPDX_LIST_URL)/exceptions.json
	$(GO) run ./internal/tools/spdxlist -version $(SPDX_LIST_VERSION) -licenses dist/spdx/licenses.json -exceptions dist/spdx/exceptions.json -out internal/licence

chart-schemas: ## Download the vendored kubeconform schemas (network), checked against their pinned hashes
	@set -e; for s in $(CHART_SCHEMAS); do \
		url=$${s%%,*}; path=$${s#*,}; sha=$${path#*,}; path=$${path%%,*}; \
		mkdir -p "$$(dirname "$$path")"; \
		curl -fsSL --proto '=https' -o "$$path.download" "$$url"; \
		got=$$(git hash-object "$$path.download"); \
		if [ "$$got" != "$$sha" ]; then echo "chart-schemas: $$url: git blob $$got, want $$sha" >&2; exit 1; fi; \
		mv "$$path.download" "$$path"; echo "chart-schemas: $$path"; \
	done

# The chart ships the stowhouse configuration verbatim in a ConfigMap; this
# renders it for every values set and runs `stowhouse check-config` on it.
# check-config loads the tokens file, which lives in a Secret, so the render
# points config.auth.tokens_file at an empty local one. The tls set is left
# out: check-config reads the certificate, which is in a Secret too, and
# test/chart checks that configuration.
chart-config-check: $(HELM) ## Render the chart's ConfigMap and validate it with stowhouse check-config
	@set -e; mkdir -p $(CHART_OUT); \
	printf 'tokens: []\n' > $(CHART_OUT)/tokens.yaml; \
	$(GO) build -o $(CHART_OUT)/stowhouse ./cmd/stowhouse; \
	$(foreach v,$(filter-out tls,$(CHART_VALUE_SETS)),\
	$(HELM) template stowhouse $(CHART) $(call chart-values,$(v)) --set image.tag=chart-config-test --set config.auth.tokens_file=$(CURDIR)/$(CHART_OUT)/tokens.yaml --show-only templates/configmap.yaml > $(CHART_OUT)/$(v)-configmap.yaml; \
	awk '/^  stowhouse.yaml: \|$$/ { f = 1; next } f && /^    / { sub(/^    /, ""); print; next } f { exit }' $(CHART_OUT)/$(v)-configmap.yaml > $(CHART_OUT)/$(v)-stowhouse.yaml; \
	test -s $(CHART_OUT)/$(v)-stowhouse.yaml; \
	$(CHART_OUT)/stowhouse check-config -config $(CHART_OUT)/$(v)-stowhouse.yaml > /dev/null; \
	echo "chart-config-check: $(v): valid";)
	@$(CHART)/ci/image-config-check.sh $(HELM) $(CHART) $(CHART_OUT) $(CHART_OUT)/stowhouse

tools: tools-lint tools-release tools-chart tools-oci ## Install every pinned tool into ./bin
tools-lint: $(GOLANGCI_LINT)
tools-release: $(GORELEASER) $(COSIGN) $(SYFT)
tools-chart: $(HELM) $(KUBECONFORM)
tools-oci: $(CRANE) $(ORAS) $(SKOPEO) $(HELM) $(COSIGN) $(NOTATION)
tools-clients: $(OAPI_CODEGEN) ## Install the generator of the Go API client
tools-conda: $(MICROMAMBA) ## Install the micromamba the conda end-to-end test runs when it is there
	ln -sf $(notdir $(MICROMAMBA)) $(TOOLS_DIR)/micromamba
tools-scan: $(TRIVY) $(GRYPE) ## Install the Trivy and Grype the online scan test runs
tools-terraform: $(TERRAFORM) ## Install the terraform CLI the Terraform acceptance test runs
tools-dotnet: $(DOTNET) ## Install the .NET SDK the NuGet tests run
tools-dart: $(DART) ## Install the Dart SDK the pub tests run
# The MCP clients (ADR 0133) are npm packages, pinned with all they depend on
# by the lockfile beside the script that uses them.
tools-mcp: ## Install the MCP clients the MCP end-to-end test runs when they are there
	npm ci --prefix test/e2e/testdata/mcp-client --ignore-scripts --no-audit --no-fund --loglevel=error

release-check: $(GORELEASER) ## Validate .goreleaser.yaml
	$(GORELEASER) check

release-snapshot: $(GORELEASER) ## Build release artifacts locally without publishing or signing
	$(GORELEASER) release --snapshot --clean --skip=publish,sign,ko,sbom

# One binary for each operating system and each architecture of the release,
# built as release-snapshot builds them: half its compiling, and no archives
# or packages. CI runs it on pull requests that change nothing only the full
# snapshot exercises.
release-build: $(GORELEASER) ## Build the linux/amd64 and darwin/arm64 release binaries only
	GOOS=linux GOARCH=amd64 $(GORELEASER) build --snapshot --clean --single-target
	GOOS=darwin GOARCH=arm64 $(GORELEASER) build --snapshot --clean --single-target

# The Windows build is the client commands only (ADR 0155), and nothing here
# can run it: this is a compile check. Every package must build, since one
# binary holds them all; go vet, which also compiles the tests, runs on the
# packages the client commands are made of. The tests of the server's packages
# use Unix system calls and are not meant to compile there.
WINDOWS_CLIENT_PACKAGES := ./cmd/... ./internal/client/... ./internal/clientconfig/... ./internal/sandboxsetup/... ./internal/mcp/... ./internal/lockfile/...
windows-check: ## Cross-compile for windows/amd64 and windows/arm64, and vet the client packages
	GOOS=windows GOARCH=amd64 $(GO) build ./...
	GOOS=windows GOARCH=arm64 $(GO) build ./...
	GOOS=windows GOARCH=amd64 $(GO) vet $(WINDOWS_CLIENT_PACKAGES)

# The clients first, under the tag's version: .goreleaser.yaml attaches what
# is in clients/dist. The release workflow makes them in a job of its own,
# without the credentials of the release, and runs release-publish in the next.
release: tools-release ## Full release from this machine: the API clients, then release-publish
	tag=$$(git describe --tags --exact-match) && $(MAKE) clients CLIENTS_VERSION="$${tag#v}"
	$(MAKE) release-publish

# GoReleaser only warns when a file to attach is missing, so look first.
release-publish: tools-release ## Release the tag with the clients in clients/dist; run by .github/workflows/release.yml
	@tag=$$(git describe --tags --exact-match) && v="$${tag#v}" && cd clients/dist && \
	for f in "stowhouse-client-go_$$v.zip" "stowhouse-client-go_$$v.mod" "stowhouse-stowhouse-client-$$v.tgz" stowhouse_client-*.whl stowhouse_client-*.tar.gz; do \
		test -f "$$f" || { echo "clients/dist has no $$f: run make clients CLIENTS_VERSION=$$v" >&2; exit 1; }; \
	done
	PATH="$(TOOLS_DIR):$$PATH" $(GORELEASER) release --clean --parallelism 1

clean:
	rm -rf dist

clean-tools:
	rm -rf $(TOOLS_DIR)
