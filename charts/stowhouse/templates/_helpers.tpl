{{/*
Names and labels.
*/}}
{{- define "stowhouse.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "stowhouse.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- $name := default .Chart.Name .Values.nameOverride -}}
{{- if contains $name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.selectorLabels" -}}
app.kubernetes.io/name: {{ include "stowhouse.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "stowhouse.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{ include "stowhouse.selectorLabels" . }}
app.kubernetes.io/version: {{ include "stowhouse.imageTag" . | trunc 63 | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- with .Values.commonLabels }}
{{ toYaml . }}
{{- end }}
{{- end -}}

{{- define "stowhouse.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}
{{- default (include "stowhouse.fullname" .) .Values.serviceAccount.name -}}
{{- else -}}
{{- default "default" .Values.serviceAccount.name -}}
{{- end -}}
{{- end -}}

{{/*
Image reference: repository[:tag][@digest].
*/}}
{{- define "stowhouse.imageTag" -}}
{{- default .Chart.AppVersion .Values.image.tag -}}
{{- end -}}

{{- define "stowhouse.image" -}}
{{- $ref := printf "%s:%s" .Values.image.repository (include "stowhouse.imageTag" .) -}}
{{- with .Values.image.digest -}}
{{- $ref = printf "%s@%s" $ref . -}}
{{- end -}}
{{- $ref -}}
{{- end -}}

{{/*
Released images through 0.6.0 predate the file-definition switch and reject
the key, so the chart omits it for them. The schema follows the binary that
runs, which the chart can only infer:
- image.configSchema "legacy" or "current" decides it outright; use it for a
  tag that is not a release version.
- Otherwise a release tag of 0.6.0 or older is legacy. The default appVersion
  and other newer release tags use the current schema.
- A digest with no tag is current: the digest selects the binary, and the
  appVersion fallback names a release it need not be. Set image.tag or
  image.configSchema to pin such a digest to a legacy image.
*/}}
{{- define "stowhouse.legacyFileDefinitions" -}}
{{- $schema := .Values.image.configSchema | default "" -}}
{{- if eq $schema "legacy" -}}
true
{{- else if eq $schema "" -}}
{{- $tag := include "stowhouse.imageTag" . -}}
{{- $digestOnly := and .Values.image.digest (not .Values.image.tag) -}}
{{- if and (not $digestOnly) (regexMatch "^v?[0-9]+[.][0-9]+[.][0-9]+$" $tag) (semverCompare "<= 0.6.0" $tag) -}}
true
{{- end -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.fileDefinitionsEnabled" -}}
{{- if dig "file_definitions_enabled" true .Values.config -}}true{{- end -}}
{{- end -}}

{{- define "stowhouse.config" -}}
{{- $config := .Values.config -}}
{{- if include "stowhouse.legacyFileDefinitions" . -}}
{{- $config = omit $config "file_definitions_enabled" -}}
{{- else if not (hasKey $config "file_definitions_enabled") -}}
{{- $config = merge (dict "file_definitions_enabled" true) $config -}}
{{- end -}}
{{- toYaml $config -}}
{{- end -}}

{{/*
Values read from the stowhouse configuration, with the defaults stowhouse
itself applies.
*/}}
{{- define "stowhouse.listenPort" -}}
{{- $listen := toString (dig "server" "listen" ":8080" .Values.config) -}}
{{- $port := regexFind "[0-9]+$" $listen -}}
{{- if not $port -}}
{{- fail (printf "config.server.listen %q has no port" $listen) -}}
{{- end -}}
{{- $port -}}
{{- end -}}

{{/*
The blob stores of the configuration, as a JSON list of setting and block:
config.storage.blob, and during a move to another store the one in
config.storage.blob_move (docs/helm.md, "Moving the blobs to another store").
*/}}
{{- define "stowhouse.blobStores" -}}
{{- $stores := list (dict "setting" "storage.blob" "block" (dig "storage" "blob" (dict) .Values.config)) -}}
{{- $move := dig "storage" "blob_move" (dict) .Values.config | default dict -}}
{{- range $side := list "to" "from" -}}
{{- with get $move $side -}}
{{- $stores = append $stores (dict "setting" (printf "storage.blob_move.%s" $side) "block" .) -}}
{{- end -}}
{{- end -}}
{{- toJson $stores -}}
{{- end -}}

{{/*
stowhouse.blobBlock: a list of the root context and a type. The settings of
the first blob store of that type, as JSON; an empty map without one. The
chart's s3, azure and gcs Secrets are for it.
*/}}
{{- define "stowhouse.blobBlock" -}}
{{- $type := index . 1 -}}
{{- $found := dict -}}
{{- range reverse (include "stowhouse.blobStores" (index . 0) | fromJsonArray) -}}
{{- if eq (toString .block.type) $type -}}
{{- $found = get .block $type | default dict -}}
{{- end -}}
{{- end -}}
{{- toJson $found -}}
{{- end -}}

{{/*
The types of the blob stores, one or two, as a JSON list.
*/}}
{{- define "stowhouse.blobTypes" -}}
{{- $types := list -}}
{{- range include "stowhouse.blobStores" . | fromJsonArray -}}
{{- $types = append $types (toString .block.type) -}}
{{- end -}}
{{- toJson $types -}}
{{- end -}}

{{/*
"true" when the S3 keys come from a Secret: a blob store of type s3 with
s3.credentials unset or "env". With a role
(web-identity, pod-identity, instance-metadata) the chart reads no S3
Secret.
*/}}
{{- define "stowhouse.s3StaticCredentials" -}}
{{- if and (has "s3" (include "stowhouse.blobTypes" . | fromJsonArray)) (has (toString (include "stowhouse.blobBlock" (list . "s3") | fromJson | dig "credentials" "env")) (list "" "env")) -}}
true
{{- end -}}
{{- end -}}

{{/*
"true" when the Azure account key comes from a Secret.
*/}}
{{- define "stowhouse.azureSharedKey" -}}
{{- if eq (toString (include "stowhouse.blobBlock" (list . "azure") | fromJson | dig "credentials" "")) "shared-key" -}}
true
{{- end -}}
{{- end -}}

{{/*
The path of the Google service account key file, when the blob store reads
one.
*/}}
{{- define "stowhouse.gcsKeyFile" -}}
{{- $gcs := include "stowhouse.blobBlock" (list . "gcs") | fromJson -}}
{{- if eq (toString (dig "credentials" "" $gcs)) "service-account-key" -}}
{{- dig "key_file" "" $gcs -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.dsnEnv" -}}
{{- dig "storage" "metadata" "postgres" "dsn_env" "STOWHOUSE_POSTGRES_DSN" .Values.config -}}
{{- end -}}

{{- define "stowhouse.upstreamCredentialsDir" -}}
{{- dig "upstream_credentials" "dir" "" .Values.config -}}
{{- end -}}

{{/*
"true" when stowhouse serves https itself (config.server.tls).
*/}}
{{- define "stowhouse.tls" -}}
{{- if dig "server" "tls" "" .Values.config -}}
true
{{- end -}}
{{- end -}}

{{/*
"true" when the web UI signs people in with a SAML identity provider
(config.ui.saml_providers, ADR 0138).
*/}}
{{- define "stowhouse.samlEnabled" -}}
{{- if and (include "stowhouse.uiEnabled" .) (dig "ui" "saml_providers" "" .Values.config) -}}
true
{{- end -}}
{{- end -}}

{{/*
The directory config.server.tls.client_auth.ca_file is in, when
tls.clientCA names the Secret or ConfigMap to mount there; empty otherwise.
*/}}
{{- define "stowhouse.clientCADir" -}}
{{- if or .Values.tls.clientCA.existingSecret .Values.tls.clientCA.existingConfigMap -}}
{{- clean (dir (toString (dig "server" "tls" "client_auth" "ca_file" "" .Values.config))) -}}
{{- end -}}
{{- end -}}

{{/*
stowhouse.probe: a list of the root context and a probe. With
config.server.tls, an httpGet to the container's port gets the scheme HTTPS.
The kubelet does not check the certificate.
*/}}
{{- define "stowhouse.probe" -}}
{{- $root := index . 0 -}}
{{- $probe := index . 1 -}}
{{- $get := dig "httpGet" dict $probe -}}
{{- if and $get (include "stowhouse.tls" $root) (has (toString $get.port) (list "http" (include "stowhouse.listenPort" $root))) -}}
{{- if and $get.scheme (ne $get.scheme "HTTPS") -}}
{{- fail (printf "a probe's httpGet.scheme %s cannot work with config.server.tls: leave it out, and the chart sets HTTPS" $get.scheme) -}}
{{- end -}}
{{- $probe = merge (dict "httpGet" (dict "scheme" "HTTPS")) (deepCopy $probe) -}}
{{- end -}}
{{- toYaml $probe -}}
{{- end -}}

{{- define "stowhouse.tokensFile" -}}
{{- dig "auth" "tokens_file" "" .Values.config -}}
{{- end -}}

{{- define "stowhouse.uiEnabled" -}}
{{- if dig "ui" "enabled" false .Values.config -}}
true
{{- end -}}
{{- end -}}

{{- /* Single sign-on is on: the UI is on and has a ui.oidc block or
ui.oidc_providers. A UI with only ui.local_users has no identity provider, so no client secret and no egress. */ -}}
{{- define "stowhouse.oidcEnabled" -}}
{{- if and (include "stowhouse.uiEnabled" .) (or (dig "ui" "oidc" "" .Values.config) (dig "ui" "oidc_providers" "" .Values.config)) -}}
true
{{- end -}}
{{- end -}}

{{- /* Every identity provider's client secret, as JSON {"secrets": [...]}: the
variable (env), the key in the Secret (key), the provider's name (name, empty
for ui.oidc) and the value of secrets.* for the development Secret (value). */ -}}
{{- define "stowhouse.oidcSecrets" -}}
{{- $out := list -}}
{{- if include "stowhouse.oidcEnabled" . -}}
{{- if dig "ui" "oidc" "" .Values.config -}}
{{- $out = append $out (dict "env" (include "stowhouse.oidcSecretEnv" .) "key" .Values.oidc.key "name" "" "value" .Values.secrets.oidcClientSecret) -}}
{{- end -}}
{{- range dig "ui" "oidc_providers" list .Values.config -}}
{{- $out = append $out (dict "env" .client_secret_env "key" (printf "%s-%s" $.Values.oidc.key .name) "name" .name "value" (get $.Values.secrets.oidcProviderClientSecrets .name)) -}}
{{- end -}}
{{- end -}}
{{- dict "secrets" $out | toJson -}}
{{- end -}}

{{- define "stowhouse.oidcSecretEnv" -}}
{{- dig "ui" "oidc" "client_secret_env" "STOWHOUSE_OIDC_CLIENT_SECRET" .Values.config -}}
{{- end -}}

{{- /* Directory sign-in is on: the UI is on and has a ui.ldap block. */ -}}
{{- define "stowhouse.ldapEnabled" -}}
{{- if and (include "stowhouse.uiEnabled" .) (dig "ui" "ldap" "" .Values.config) -}}
true
{{- end -}}
{{- end -}}

{{- /* The variable the service account's password goes in, or empty: without
ui.ldap, and when ui.ldap.bind_password_file names a file (extraVolumes). */ -}}
{{- define "stowhouse.ldapSecretEnv" -}}
{{- if and (include "stowhouse.ldapEnabled" .) (not (dig "ui" "ldap" "bind_password_file" "" .Values.config)) -}}
{{- dig "ui" "ldap" "bind_password_env" "STOWHOUSE_LDAP_BIND_PASSWORD" .Values.config -}}
{{- end -}}
{{- end -}}

{{- /* The variable the mail server's password goes in, or empty: without a
Secret for it (smtp.existingSecret, or secrets.smtpPassword with
secrets.create). The name is notifications.smtp.password_env, which has no
default. */ -}}
{{- define "stowhouse.smtpSecretEnv" -}}
{{- if ternary .Values.secrets.smtpPassword .Values.smtp.existingSecret .Values.secrets.create -}}
{{- dig "notifications" "smtp" "password_env" "" .Values.config -}}
{{- end -}}
{{- end -}}

{{- /* The variable the secret of the reverse proxy that signs people in goes
in, or empty: without ui.proxy_sign_in. */ -}}
{{- define "stowhouse.proxySignInSecretEnv" -}}
{{- if and (include "stowhouse.uiEnabled" .) (dig "ui" "proxy_sign_in" "" .Values.config) -}}
{{- dig "ui" "proxy_sign_in" "secret_env" "STOWHOUSE_PROXY_SIGN_IN_SECRET" .Values.config -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.metricsPath" -}}
{{- dig "metrics" "path" "/metrics" .Values.config -}}
{{- end -}}

{{/*
stowhouse.metricsRouted: "true" when the enabled HTTPRoute or Ingress may
route config.metrics.path, else empty. A match without a path, a
RegularExpression or ImplementationSpecific path, and a prefix of the
metrics path (by path element; "/" is every path) count as routing it, so
the answer errs towards true.
*/}}
{{- define "stowhouse.metricsRouted" -}}
{{- $mp := include "stowhouse.metricsPath" . -}}
{{- $routed := false -}}
{{- if .Values.httpRoute.enabled -}}
{{- if not .Values.httpRoute.matches -}}{{- $routed = true -}}{{- end -}}
{{- range .Values.httpRoute.matches -}}
{{- $p := .path | default dict -}}
{{- $type := $p.type | default "PathPrefix" | toString -}}
{{- $v := $p.value | default "/" | toString -}}
{{- if eq $type "Exact" -}}
{{- if eq $v $mp -}}{{- $routed = true -}}{{- end -}}
{{- else if eq $type "PathPrefix" -}}
{{- if or (eq $v "/") (eq (trimSuffix "/" $v) $mp) (hasPrefix (printf "%s/" (trimSuffix "/" $v)) $mp) -}}{{- $routed = true -}}{{- end -}}
{{- else -}}
{{- $routed = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if .Values.ingress.enabled -}}
{{- range .Values.ingress.hosts -}}
{{- range .paths -}}
{{- $v := .path | default "/" | toString -}}
{{- $pt := .pathType | default "Prefix" | toString -}}
{{- if eq $pt "Exact" -}}
{{- if eq $v $mp -}}{{- $routed = true -}}{{- end -}}
{{- else if eq $pt "Prefix" -}}
{{- if or (eq $v "/") (eq (trimSuffix "/" $v) $mp) (hasPrefix (printf "%s/" (trimSuffix "/" $v)) $mp) -}}{{- $routed = true -}}{{- end -}}
{{- else -}}
{{- $routed = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $routed -}}true{{- end -}}
{{- end -}}

{{/*
Secret names. secrets.create puts everything in one chart-managed Secret.
*/}}
{{- define "stowhouse.devSecretName" -}}
{{- printf "%s-dev" (include "stowhouse.fullname" .) -}}
{{- end -}}

{{- define "stowhouse.postgresSecretName" -}}
{{- if .Values.secrets.create -}}
{{- include "stowhouse.devSecretName" . -}}
{{- else -}}
{{- default (printf "%s-postgres" (include "stowhouse.fullname" .)) .Values.postgres.existingSecret -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.s3SecretName" -}}
{{- if .Values.secrets.create -}}
{{- include "stowhouse.devSecretName" . -}}
{{- else -}}
{{- default (printf "%s-s3" (include "stowhouse.fullname" .)) .Values.s3.existingSecret -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.azureSecretName" -}}
{{- if .Values.secrets.create -}}
{{- include "stowhouse.devSecretName" . -}}
{{- else -}}
{{- default (printf "%s-azure" (include "stowhouse.fullname" .)) .Values.azure.existingSecret -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.gcsSecretName" -}}
{{- if .Values.secrets.create -}}
{{- include "stowhouse.devSecretName" . -}}
{{- else -}}
{{- default (printf "%s-gcs" (include "stowhouse.fullname" .)) .Values.gcs.existingSecret -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.tokensSecretName" -}}
{{- if .Values.secrets.create -}}
{{- include "stowhouse.devSecretName" . -}}
{{- else -}}
{{- default (printf "%s-tokens" (include "stowhouse.fullname" .)) .Values.tokens.existingSecret -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.oidcSecretName" -}}
{{- if .Values.secrets.create -}}
{{- include "stowhouse.devSecretName" . -}}
{{- else -}}
{{- .Values.oidc.existingSecret -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.ldapSecretName" -}}
{{- if .Values.secrets.create -}}
{{- include "stowhouse.devSecretName" . -}}
{{- else -}}
{{- .Values.ldap.existingSecret -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.smtpSecretName" -}}
{{- if .Values.secrets.create -}}
{{- include "stowhouse.devSecretName" . -}}
{{- else -}}
{{- .Values.smtp.existingSecret -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.proxySignInSecretName" -}}
{{- if .Values.secrets.create -}}
{{- include "stowhouse.devSecretName" . -}}
{{- else -}}
{{- .Values.proxySignIn.existingSecret -}}
{{- end -}}
{{- end -}}

{{/*
stowhouse.durationSeconds converts a stowhouse duration ("5s", "1m30s",
"1d12h", "0") to whole seconds, rounded up.
*/}}
{{- define "stowhouse.durationSeconds" -}}
{{- $s := toString . | trim -}}
{{- $total := 0.0 -}}
{{- if and (ne $s "") (ne $s "0") -}}
{{- if not (regexMatch "^([0-9]+d)?([0-9]+(\\.[0-9]+)?(h|ms|m|s|us|µs|ns))*$" $s) -}}
{{- fail (printf "cannot parse duration %q" $s) -}}
{{- end -}}
{{- $units := dict "d" 86400.0 "h" 3600.0 "m" 60.0 "s" 1.0 "ms" 0.001 "us" 0.000001 "µs" 0.000001 "ns" 0.000000001 -}}
{{- range regexFindAll "[0-9]+(\\.[0-9]+)?(d|h|ms|m|s|us|µs|ns)" $s -1 -}}
{{- $n := regexFind "^[0-9]+(\\.[0-9]+)?" . | float64 -}}
{{- $u := regexReplaceAll "^[0-9]+(\\.[0-9]+)?" . "" -}}
{{- $total = addf $total (mulf $n (get $units $u)) -}}
{{- end -}}
{{- end -}}
{{- ceil $total | int -}}
{{- end -}}

{{/*
stowhouse.replicasMax is the most pods the Deployment can run at once
(before surge).
*/}}
{{- define "stowhouse.replicasMax" -}}
{{- if .Values.autoscaling.enabled -}}
{{- .Values.autoscaling.maxReplicas | int -}}
{{- else -}}
{{- .Values.replicaCount | int -}}
{{- end -}}
{{- end -}}

{{- define "stowhouse.fsOnRWO" -}}
{{- if and (has "fs" (include "stowhouse.blobTypes" . | fromJsonArray)) (not (has "ReadWriteMany" .Values.persistence.accessModes)) -}}
true
{{- end -}}
{{- end -}}

{{/*
stowhouse.requireNewer: a list of the root context, the last release that does
not know a setting, and the setting ("" for none). It fails the render when the
image is that release or an older one, which would not start with the setting.
The chart knows the image's version only from a release tag.
*/}}
{{- define "stowhouse.requireNewer" -}}
{{- $root := index . 0 -}}
{{- $last := index . 1 -}}
{{- $setting := index . 2 -}}
{{- $image := $root.Values.image -}}
{{- $tag := include "stowhouse.imageTag" $root -}}
{{- if and $setting (ne ($image.configSchema | default "") "current") (not (and $image.digest (not $image.tag))) (regexMatch "^v?[0-9]+[.][0-9]+[.][0-9]+$" $tag) -}}
{{- if semverCompare (printf "<= %s" $last) $tag -}}
{{- fail (printf "config.%s needs a Stowhouse image newer than %s: set image.tag or image.digest to one, or image.configSchema=current for a tag that is not a release version" $setting $last) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/*
stowhouse.settingAfter012: a setting of the configuration that 0.12.1 does not
know and 0.13.0 does, or nothing. A key added since 0.13.0 needs a list of its
own, not a place in this one.
*/}}
{{- define "stowhouse.settingAfter012" -}}
{{- $cfg := . -}}
{{- $found := list -}}
{{- range list "trash" "oci" "query" "projects" "notifications" "inspect" "scim" -}}
{{- if hasKey $cfg . -}}
{{- $found = append $found . -}}
{{- end -}}
{{- end -}}
{{- range list "server.tls.client_auth" "auth.client_certificates" "ui.saml_providers" "ui.certificate_sign_in" "ui.local_users.mfa.security_keys" "replication.notify" "webhooks.runtime" "audit.chain" -}}
{{- $at := $cfg -}}
{{- range splitList "." . -}}
{{- $at = kindIs "map" $at | ternary $at dict -}}
{{- $at = get $at . -}}
{{- end -}}
{{- if $at -}}
{{- $found = append $found . -}}
{{- end -}}
{{- end -}}
{{- range (dig "signing_keys" list $cfg) | default list -}}
{{- if and (kindIs "map" .) (hasKey . "vault") -}}
{{- $found = append $found "signing_keys[].vault" -}}
{{- end -}}
{{- end -}}
{{- range (dig "webhooks" "endpoints" list $cfg) | default list -}}
{{- if hasKey . "body_template" -}}
{{- $found = append $found "webhooks.endpoints[].body_template" -}}
{{- end -}}
{{- range .events | default list -}}
{{- /* The events 0.12.1 has. */ -}}
{{- if not (has . (list "package.published" "package.deleted" "package.promoted" "release.promoted" "package.refused" "finding.detected")) -}}
{{- $found = append $found (printf "webhooks.endpoints[].events with %s" .) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range (dig "repositories" list $cfg) | default list -}}
{{- if kindIs "map" . -}}
{{- if has (toString .format) (list "huggingface" "gitlfs" "pub" "swift" "ansible" "hex" "cran") -}}
{{- $found = append $found (printf "repositories[].format %s" .format) -}}
{{- end -}}
{{- if hasKey . "trash" -}}
{{- $found = append $found "repositories[].trash" -}}
{{- end -}}
{{- if kindIs "map" .replication -}}
{{- if or (hasKey .replication "notify_secret_env") (hasKey .replication "notify_secret_file") -}}
{{- $found = append $found "repositories[].replication.notify_secret_env" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- first $found | default "" -}}
{{- end -}}

{{/*
stowhouse.settingAfter013: a setting of the configuration that 0.13.1 does not
know and 0.14.0 does, or nothing. It looks for the key and not for its value,
since 0 is a setting too.
*/}}
{{- define "stowhouse.settingAfter013" -}}
{{- if hasKey (dig "server" dict .) "metadata_cache_memory" -}}
server.metadata_cache_memory
{{- end -}}
{{- end -}}

{{/*
stowhouse.validate fails the render on combinations that would deploy a
broken or unsafe release. It renders nothing.
*/}}
{{- define "stowhouse.validate" -}}
{{- $cfg := .Values.config -}}
{{- if not (include "stowhouse.fileDefinitionsEnabled" .) -}}
{{- if include "stowhouse.legacyFileDefinitions" . -}}
{{- fail "config.file_definitions_enabled=false needs a Stowhouse image newer than 0.6.0" -}}
{{- end -}}
{{- if or $cfg.repositories (dig "policy" "rules" (list) $cfg) -}}
{{- fail "config.file_definitions_enabled=false requires empty config.repositories and config.policy.rules lists" -}}
{{- end -}}
{{- end -}}
{{- if and (kindIs "map" $cfg) (hasKey (dig "runtime_repositories" (dict) $cfg) "credential_env") (include "stowhouse.legacyFileDefinitions" .) -}}
{{- fail "config.runtime_repositories.credential_env needs a Stowhouse image newer than 0.6.0: set image.tag or image.digest to one, or image.configSchema=current for a tag that is not a release version" -}}
{{- end -}}
{{- if not (kindIs "map" $cfg) -}}
{{- fail "config must be the stowhouse configuration file as a map" -}}
{{- end -}}
{{- if and .Values.image.requireDigest (not .Values.image.digest) -}}
{{- fail "image.requireDigest needs image.digest (sha256:...): a tag is mutable, so the release would not be tied to one image. Set image.digest after cosign verify, or set image.requireDigest to false" -}}
{{- end -}}
{{- $stores := include "stowhouse.blobStores" . | fromJsonArray -}}
{{- $types := include "stowhouse.blobTypes" . | fromJsonArray -}}
{{- $writable := list "/tmp" -}}

{{- /* Shutdown: preStop sleep + drain delay + 10s in-flight grace + 10s close + 5s margin. */ -}}
{{- $drain := include "stowhouse.durationSeconds" (dig "server" "shutdown_drain_delay" "5s" $cfg) | int -}}
{{- $preStop := int .Values.preStopSleepSeconds -}}
{{- $need := add $preStop $drain 25 -}}
{{- if lt (int .Values.terminationGracePeriodSeconds) $need -}}
{{- fail (printf "terminationGracePeriodSeconds (%d) must be at least preStopSleepSeconds (%ds) + config.server.shutdown_drain_delay (%ds) + 25s = %d: the preStop hook sleeps first, then stowhouse drains for the delay, waits up to 10s for in-flight requests and 10s to flush the audit log and close its stores" (int .Values.terminationGracePeriodSeconds) $preStop $drain $need) -}}
{{- end -}}

{{- /* Blob store. */ -}}
{{- range $stores -}}
{{- $blob := toString .block.type -}}
{{- if eq $blob "fs" -}}
{{- if not $.Values.persistence.enabled -}}
{{- fail (printf "config.%s.type fs needs persistence.enabled: the root filesystem is read-only and an emptyDir would lose the cache" .setting) -}}
{{- end -}}
{{- $path := toString (dig "fs" "path" "" .block) -}}
{{- $mount := trimSuffix "/" $.Values.persistence.mountPath -}}
{{- if not (or (eq $path $mount) (hasPrefix (printf "%s/" $mount) $path)) -}}
{{- fail (printf "config.%s.fs.path %q must be persistence.mountPath %q or under it" .setting $path $.Values.persistence.mountPath) -}}
{{- end -}}
{{- if and (include "stowhouse.fsOnRWO" $) (gt (include "stowhouse.replicasMax" $ | int) 1) -}}
{{- fail (printf "config.%s.type fs on a volume without ReadWriteMany allows one replica: set replicaCount 1 (and autoscaling.enabled false), use s3, azure or gcs, or persistence.accessModes [ReadWriteMany] on a POSIX filesystem with atomic rename" .setting) -}}
{{- end -}}
{{- $writable = append $writable $mount -}}
{{- else if has $blob (list "s3" "azure" "gcs") -}}
{{- $tmpDir := toString (dig $blob "temp_dir" "" .block) -}}
{{- if and $tmpDir (not (or (eq $tmpDir "/tmp") (hasPrefix "/tmp/" $tmpDir))) -}}
{{- fail (printf "config.%s.%s.temp_dir %q must be /tmp or under it: the root filesystem is read-only and /tmp is the writable tmp volume" .setting $blob $tmpDir) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and .Values.persistence.enabled (not (has "fs" $types)) (has (first $types) (list "s3" "azure" "gcs")) -}}
{{- fail "persistence.enabled is only for config.storage.blob.type fs" -}}
{{- end -}}
{{- $blob := first $types -}}
{{- $new := "" -}}
{{- if gt (len $types) 1 -}}
{{- $new = "blob_move" -}}
{{- else if has $blob (list "azure" "gcs") -}}
{{- $new = printf "blob.type %s" $blob -}}
{{- else if and (eq $blob "s3") (dig "storage" "blob" "s3" "sse" "" $cfg) -}}
{{- $new = "blob.s3.sse" -}}
{{- else if dig "storage" "blob" "signed_urls" "" $cfg -}}
{{- $new = "blob.signed_urls" -}}
{{- end -}}
{{- $retentionVersions := false -}}
{{- range $cfg.repositories -}}
{{- if and (kindIs "map" .) (kindIs "map" .retention) -}}
{{- if .retention.versions -}}
{{- $retentionVersions = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if $new -}}
{{- $new = printf "storage.%s" $new -}}
{{- else if include "stowhouse.tls" . -}}
{{- $new = "server.tls" -}}
{{- else if dig "server" "rate_limits" "" $cfg -}}
{{- $new = "server.rate_limits" -}}
{{- else if dig "auth" "agent_runs" "" $cfg -}}
{{- $new = "auth.agent_runs" -}}
{{- else if dig "ui" "title" "" $cfg -}}
{{- $new = "ui.title" -}}
{{- else if dig "ui" "banner" "" $cfg -}}
{{- $new = "ui.banner" -}}
{{- else if dig "ui" "proxy_sign_in" "" $cfg -}}
{{- $new = "ui.proxy_sign_in" -}}
{{- else if dig "ui" "local_users" "mfa" "" $cfg -}}
{{- $new = "ui.local_users.mfa" -}}
{{- else if dig "ui" "local_users" "password_max_age" "" $cfg -}}
{{- $new = "ui.local_users.password_max_age" -}}
{{- else if dig "replication" "config" "" $cfg -}}
{{- $new = "replication.config" -}}
{{- else if dig "replication" "serve_config" "" $cfg -}}
{{- $new = "replication.serve_config" -}}
{{- else if $retentionVersions -}}
{{- $new = "repositories[].retention.versions" -}}
{{- else if dig "releases" "signing_key_envs" "" $cfg -}}
{{- $new = "releases.signing_key_envs" -}}
{{- else if dig "profiles" "" $cfg -}}
{{- $new = "profiles" -}}
{{- else -}}
{{- range $kind := list "tokens" "federation" -}}
{{- range (dig "auth" $kind list $cfg) | default list -}}
{{- if hasKey . "allowed_cidrs" -}}
{{- $new = printf "auth.%s[].allowed_cidrs" $kind -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- range (dig "webhooks" "endpoints" list $cfg) -}}
{{- if has "release.promoted" (.events | default list) -}}
{{- $new = "webhooks.endpoints[].events with release.promoted" -}}
{{- end -}}
{{- end -}}
{{- range (dig "repositories" list $cfg) -}}
{{- if dig "oci" "index_upstream_sboms" "" . -}}
{{- $new = "repositories[].oci.index_upstream_sboms" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- include "stowhouse.requireNewer" (list . "0.12.1" (include "stowhouse.settingAfter012" $cfg)) -}}
{{- include "stowhouse.requireNewer" (list . "0.13.1" (include "stowhouse.settingAfter013" $cfg)) -}}
{{- include "stowhouse.requireNewer" (list . "0.11.0" $new) -}}
{{- if eq (toString (include "stowhouse.blobBlock" (list . "gcs") | fromJson | dig "credentials" "")) "service-account-key" -}}
{{- $kf := include "stowhouse.gcsKeyFile" . -}}
{{- if not (hasPrefix "/" $kf) -}}
{{- fail (printf "config.storage.blob.gcs.key_file %q must be set to an absolute path: the key is mounted there from the gcs Secret" $kf) -}}
{{- end -}}
{{- $dir := dir $kf -}}
{{- if or (eq $dir "/") (eq $dir "/tmp") (hasPrefix "/tmp/" $dir) (eq $dir "/etc/stowhouse/config") (and (include "stowhouse.tokensFile" .) (eq $dir (dir (include "stowhouse.tokensFile" .)))) -}}
{{- fail (printf "config.storage.blob.gcs.key_file %q needs a directory of its own (it is mounted from the gcs Secret), such as /etc/stowhouse/gcs" $kf) -}}
{{- end -}}
{{- end -}}

{{- /* Audit file output must land on a writable volume. */ -}}
{{- $audit := toString (dig "audit" "output" "stderr" $cfg) -}}
{{- if hasPrefix "/" $audit -}}
{{- $ok := false -}}
{{- range $writable -}}
{{- if hasPrefix (printf "%s/" .) $audit -}}{{- $ok = true -}}{{- end -}}
{{- end -}}
{{- if not $ok -}}
{{- fail (printf "config.audit.output %q is not on a writable volume (%s); use stderr or stdout" $audit (join ", " $writable)) -}}
{{- end -}}
{{- end -}}

{{- /* Tokens file. */ -}}
{{- $tf := include "stowhouse.tokensFile" . -}}
{{- if $tf -}}
{{- if not (hasPrefix "/" $tf) -}}
{{- fail (printf "config.auth.tokens_file %q must be absolute" $tf) -}}
{{- end -}}
{{- $dir := dir $tf -}}
{{- if or (eq $dir "/") (eq $dir "/tmp") (hasPrefix "/tmp/" $dir) (eq $dir "/etc/stowhouse/config") -}}
{{- fail (printf "config.auth.tokens_file %q needs a directory of its own (it is mounted from the tokens Secret), such as /etc/stowhouse/tokens" $tf) -}}
{{- end -}}
{{- if and .Values.secrets.create (not .Values.secrets.tokensFile) -}}
{{- fail "secrets.create with config.auth.tokens_file needs secrets.tokensFile" -}}
{{- end -}}
{{- end -}}

{{- /* Upstream credentials. A directory set without the Secret is the
       operator's to mount (extraVolumes: a CSI driver, a projected volume). */ -}}
{{- if .Values.upstreamCredentials.existingSecret -}}
{{- $dir := include "stowhouse.upstreamCredentialsDir" . -}}
{{- if not $dir -}}
{{- fail "upstreamCredentials.existingSecret needs config.upstream_credentials.dir, the directory it is mounted at, such as /etc/stowhouse/upstream-credentials" -}}
{{- end -}}
{{- if not (hasPrefix "/" $dir) -}}
{{- fail (printf "config.upstream_credentials.dir %q must be absolute" $dir) -}}
{{- end -}}
{{- $clean := clean $dir -}}
{{- if or (eq $clean "/") (eq $clean "/tmp") (hasPrefix "/tmp/" $clean) (eq $clean "/etc/stowhouse") (eq $clean "/etc/stowhouse/config") (and $tf (eq $clean (dir $tf))) -}}
{{- fail (printf "config.upstream_credentials.dir %q needs to be a directory of its own (it is mounted from upstreamCredentials.existingSecret), such as /etc/stowhouse/upstream-credentials" $dir) -}}
{{- end -}}
{{- end -}}

{{- if and .Values.service.externalTrafficPolicy (eq .Values.service.type "ClusterIP") -}}
{{- fail "service.externalTrafficPolicy needs service.type LoadBalancer or NodePort: the Kubernetes API refuses it for a ClusterIP Service" -}}
{{- end -}}

{{- /* The server's own TLS. A pair set without the Secret is the operator's to
       mount (extraVolumes: a CSI driver that issues certificates). */ -}}
{{- if .Values.tls.existingSecret -}}
{{- $tls := dig "server" "tls" dict $cfg | default dict -}}
{{- $cert := toString ($tls.cert_file | default "") -}}
{{- $key := toString ($tls.key_file | default "") -}}
{{- if not (and $cert $key) -}}
{{- fail "tls.existingSecret needs config.server.tls.cert_file and config.server.tls.key_file, where it is mounted, such as /etc/stowhouse/tls/tls.crt and /etc/stowhouse/tls/tls.key" -}}
{{- end -}}
{{- $dir := clean (dir $cert) -}}
{{- if or (not (hasPrefix "/" $cert)) (ne $dir (clean (dir $key))) (eq (base $cert) (base $key)) -}}
{{- fail (printf "config.server.tls.cert_file %q and key_file %q must be two absolute paths in one directory: tls.existingSecret is mounted there" $cert $key) -}}
{{- end -}}
{{- $taken := list "/" "/tmp" "/etc/stowhouse" "/etc/stowhouse/config" -}}
{{- if $tf -}}{{- $taken = append $taken (clean (dir $tf)) -}}{{- end -}}
{{- with include "stowhouse.gcsKeyFile" . -}}{{- $taken = append $taken (clean (dir .)) -}}{{- end -}}
{{- with include "stowhouse.upstreamCredentialsDir" . -}}{{- $taken = append $taken (clean .) -}}{{- end -}}
{{- if or (has $dir $taken) (hasPrefix "/tmp/" $dir) -}}
{{- fail (printf "config.server.tls.cert_file %q needs a directory of its own (it is mounted from tls.existingSecret), such as /etc/stowhouse/tls" $cert) -}}
{{- end -}}
{{- end -}}

{{- /* Client certificates (ADR 0142). Without tls.clientCA the files are
       the operator's to mount (extraVolumes). */ -}}
{{- $ca := .Values.tls.clientCA -}}
{{- $clientAuth := dig "server" "tls" "client_auth" dict $cfg | default dict -}}
{{- $clientMode := toString ($clientAuth.mode | default "off") -}}
{{- if or $ca.existingSecret $ca.existingConfigMap -}}
{{- if and $ca.existingSecret $ca.existingConfigMap -}}
{{- fail "tls.clientCA.existingSecret and tls.clientCA.existingConfigMap are both set: the authorities come from one of them" -}}
{{- end -}}
{{- $caFile := toString ($clientAuth.ca_file | default "") -}}
{{- $crlFile := toString ($clientAuth.crl_file | default "") -}}
{{- if or (eq $clientMode "off") (not (hasPrefix "/" $caFile)) -}}
{{- fail "tls.clientCA needs config.server.tls.client_auth with mode request or require and ca_file, an absolute path where the authorities are mounted, such as /etc/stowhouse/client-ca/ca.crt" -}}
{{- end -}}
{{- $dir := clean (dir $caFile) -}}
{{- $taken := list "/" "/tmp" "/etc/stowhouse" "/etc/stowhouse/config" -}}
{{- if $tf -}}{{- $taken = append $taken (clean (dir $tf)) -}}{{- end -}}
{{- with include "stowhouse.gcsKeyFile" . -}}{{- $taken = append $taken (clean (dir .)) -}}{{- end -}}
{{- with include "stowhouse.upstreamCredentialsDir" . -}}{{- $taken = append $taken (clean .) -}}{{- end -}}
{{- if .Values.tls.existingSecret -}}{{- $taken = append $taken (clean (dir (toString (dig "server" "tls" "cert_file" "" $cfg)))) -}}{{- end -}}
{{- if or (has $dir $taken) (hasPrefix "/tmp/" $dir) -}}
{{- fail (printf "config.server.tls.client_auth.ca_file %q needs a directory of its own (it is mounted from tls.clientCA), such as /etc/stowhouse/client-ca" $caFile) -}}
{{- end -}}
{{- if and $crlFile (not $ca.crlKey) -}}
{{- fail "config.server.tls.client_auth.crl_file with tls.clientCA needs tls.clientCA.crlKey: the key of the revocation lists in the same Secret or ConfigMap" -}}
{{- end -}}
{{- if and $ca.crlKey (or (not $crlFile) (ne (clean (dir $crlFile)) $dir) (eq (base $crlFile) (base $caFile))) -}}
{{- fail (printf "tls.clientCA.crlKey needs config.server.tls.client_auth.crl_file, another file in the directory of ca_file (%s), where it is mounted" $dir) -}}
{{- end -}}
{{- end -}}
{{- /* The kubelet presents no certificate, so with mode require no httpGet
       probe ever succeeds and no pod becomes ready. */ -}}
{{- if eq $clientMode "require" -}}
{{- range $name := list "startupProbe" "livenessProbe" "readinessProbe" -}}
{{- if dig "httpGet" "" (index $.Values $name | default dict) -}}
{{- fail (printf "config.server.tls.client_auth.mode require refuses the kubelet, which has no client certificate: %s.httpGet would never succeed. Use mode request (a client without a certificate then needs a token), or probes that are not httpGet" $name) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /* Development Secret. */ -}}
{{- if .Values.secrets.create -}}
{{- if not .Values.secrets.postgresDSN -}}
{{- fail "secrets.create needs secrets.postgresDSN" -}}
{{- end -}}
{{- if and (include "stowhouse.s3StaticCredentials" .) (not (and .Values.secrets.s3AccessKeyID .Values.secrets.s3SecretAccessKey)) -}}
{{- fail "secrets.create with config.storage.blob.type s3 needs secrets.s3AccessKeyID and secrets.s3SecretAccessKey (or config.storage.blob.s3.credentials naming a role source)" -}}
{{- end -}}
{{- if and (include "stowhouse.azureSharedKey" .) (not .Values.secrets.azureAccountKey) -}}
{{- fail "secrets.create with config.storage.blob.azure.credentials shared-key needs secrets.azureAccountKey" -}}
{{- end -}}
{{- if and (include "stowhouse.gcsKeyFile" .) (not .Values.secrets.gcsKeyFile) -}}
{{- fail "secrets.create with config.storage.blob.gcs.credentials service-account-key needs secrets.gcsKeyFile" -}}
{{- end -}}
{{- end -}}

{{- /* Web UI (docs/ui.md): stowhouse refuses to start without these. */ -}}
{{- if include "stowhouse.uiEnabled" . -}}
{{- if not (dig "server" "base_url" "" $cfg) -}}
{{- fail "config.ui.enabled needs config.server.base_url: the OIDC redirect URI (<base_url>/ui/auth/callback), the session cookie and the CSRF origin check are built from it" -}}
{{- end -}}
{{- if not (or (include "stowhouse.oidcEnabled" .) (include "stowhouse.samlEnabled" .) (dig "ui" "ldap" "" $cfg) (dig "ui" "proxy_sign_in" "" $cfg) (dig "ui" "certificate_sign_in" "" $cfg) (dig "ui" "local_users" "enabled" false $cfg)) -}}
{{- fail "config.ui.enabled needs a config.ui.oidc block (issuer, client_id, admin_groups or viewer_groups), config.ui.oidc_providers, config.ui.saml_providers, a config.ui.ldap block, a config.ui.proxy_sign_in block, a config.ui.certificate_sign_in block or config.ui.local_users.enabled" -}}
{{- end -}}
{{- if include "stowhouse.oidcEnabled" . -}}
{{- if .Values.secrets.create -}}
{{- range (include "stowhouse.oidcSecrets" . | fromJson).secrets -}}
{{- if not .value -}}
{{- fail (printf "secrets.create with config.ui.enabled needs %s" (ternary (printf "secrets.oidcProviderClientSecrets.%s" .name) "secrets.oidcClientSecret" (ne .name ""))) -}}
{{- end -}}
{{- end -}}
{{- else if not .Values.oidc.existingSecret -}}
{{- fail "config.ui.enabled needs oidc.existingSecret: a Secret holding the OIDC client secret under oidc.key, and that of each of config.ui.oidc_providers under <oidc.key>-<name>" -}}
{{- end -}}
{{- if and .Values.networkPolicy.enabled (not (or .Values.networkPolicy.egress.upstream.cidrs .Values.networkPolicy.egress.oidc.cidrs .Values.networkPolicy.egress.oidc.to .Values.networkPolicy.egress.extra)) -}}
{{- fail "networkPolicy.enabled with config.ui.enabled: the pods must reach the OIDC issuer, but networkPolicy.egress.upstream.cidrs, networkPolicy.egress.oidc and networkPolicy.egress.extra are all empty" -}}
{{- end -}}
{{- end -}}
{{- if include "stowhouse.samlEnabled" . -}}
{{- /* The request signing key, when there is one, is the operator's to give:
       extraEnv from a Secret, or a file mounted with extraVolumes. */ -}}
{{- range (dig "ui" "saml_providers" list $cfg) -}}
{{- if and (kindIs "map" .) .idp_metadata_url (not .idp_metadata_file) $.Values.networkPolicy.enabled (not (or $.Values.networkPolicy.egress.upstream.cidrs $.Values.networkPolicy.egress.extra)) -}}
{{- fail (printf "networkPolicy.enabled with config.ui.saml_providers: the pods must fetch the metadata of %q from idp_metadata_url, but networkPolicy.egress.upstream.cidrs and networkPolicy.egress.extra are both empty. Add a rule to networkPolicy.egress.extra, or mount the metadata and set idp_metadata_file" (toString .name)) -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if include "stowhouse.ldapEnabled" . -}}
{{- if include "stowhouse.ldapSecretEnv" . -}}
{{- if .Values.secrets.create -}}
{{- if not .Values.secrets.ldapBindPassword -}}
{{- fail "secrets.create with config.ui.ldap needs secrets.ldapBindPassword" -}}
{{- end -}}
{{- else if not .Values.ldap.existingSecret -}}
{{- fail "config.ui.ldap needs ldap.existingSecret: a Secret holding the password of the LDAP service account under ldap.key (or config.ui.ldap.bind_password_file)" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.networkPolicy.enabled (not (or .Values.networkPolicy.egress.ldap.cidrs .Values.networkPolicy.egress.ldap.to .Values.networkPolicy.egress.extra)) -}}
{{- fail "networkPolicy.enabled with config.ui.ldap: the pods must reach the LDAP servers; list them in networkPolicy.egress.ldap (cidrs or to, and ports)" -}}
{{- end -}}
{{- end -}}
{{- if include "stowhouse.proxySignInSecretEnv" . -}}
{{- if .Values.secrets.create -}}
{{- if not .Values.secrets.proxySignInSecret -}}
{{- fail "secrets.create with config.ui.proxy_sign_in needs secrets.proxySignInSecret" -}}
{{- end -}}
{{- else if not .Values.proxySignIn.existingSecret -}}
{{- fail "config.ui.proxy_sign_in needs proxySignIn.existingSecret: a Secret holding, under proxySignIn.key, the secret the reverse proxy sends" -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{- /* Mail. A Secret for the password needs the name of its variable. */ -}}
{{- if and (ternary .Values.secrets.smtpPassword .Values.smtp.existingSecret .Values.secrets.create) (not (dig "notifications" "smtp" "password_env" "" $cfg)) -}}
{{- fail "smtp.existingSecret (secrets.smtpPassword with secrets.create) needs config.notifications.smtp.password_env: the name of the variable the mail server's password goes in" -}}
{{- end -}}

{{- /* Metrics scraping. stowhouse refuses require_token without a token
source (config validate: metrics.require_token). */ -}}
{{- if and (dig "metrics" "require_token" false $cfg) (not (or (dig "auth" "tokens" nil $cfg) (dig "auth" "tokens_file" "" $cfg) (dig "auth" "federation" nil $cfg))) -}}
{{- fail "config.metrics.require_token needs config.auth.tokens, config.auth.tokens_file or config.auth.federation: the scrape token must come from one of them" -}}
{{- end -}}
{{- if .Values.serviceMonitor.enabled -}}
{{- if not (dig "metrics" "enabled" true $cfg) -}}
{{- fail "serviceMonitor.enabled needs config.metrics.enabled" -}}
{{- end -}}
{{- if and (include "stowhouse.tls" .) (not .Values.serviceMonitor.tlsConfig) -}}
{{- fail "serviceMonitor.enabled with config.server.tls needs serviceMonitor.tlsConfig: Prometheus connects to the pod's address, so give it serverName, a name in the certificate, and ca when the certificate is from a private CA" -}}
{{- end -}}
{{- if and (dig "metrics" "require_token" false $cfg) (not .Values.serviceMonitor.authorization.secretName) -}}
{{- fail "config.metrics.require_token needs serviceMonitor.authorization.secretName (a Secret holding a token granted [\"*\"])" -}}
{{- end -}}
{{- end -}}
{{- if and .Values.prometheusRule.enabled (not (dig "metrics" "enabled" true $cfg)) -}}
{{- fail "prometheusRule.enabled needs config.metrics.enabled: its alerts are on stowhouse's own metrics" -}}
{{- end -}}

{{- if and .Values.autoscaling.enabled (lt (int .Values.autoscaling.maxReplicas) (int .Values.autoscaling.minReplicas)) -}}
{{- fail "autoscaling.maxReplicas must be at least autoscaling.minReplicas" -}}
{{- end -}}
{{- end -}}

{{/*
CIDR helpers for networkPolicy.egress.upstream (sprig has no CIDR functions).
An address is held as 16-bit groups: 2 for IPv4, 8 for IPv6.
*/}}

{{/*
stowhouse.cidr.parse: dict "v" value "key" values key. Returns JSON
{"v6": bool, "p": prefix, "g": groups}, or fails naming the key.
IPv4-in-IPv6 notation (::ffff:1.2.3.4) is not accepted.
*/}}
{{- define "stowhouse.cidr.parse" -}}
{{- $bad := printf "%s: %s is not a valid CIDR (want addr/prefix, IPv4 or IPv6)" .key (toString .v | quote) -}}
{{- if not (kindIs "string" .v) -}}{{- fail $bad -}}{{- end -}}
{{- $parts := splitList "/" .v -}}
{{- if ne (len $parts) 2 -}}{{- fail $bad -}}{{- end -}}
{{- $addr := index $parts 0 -}}
{{- if not (regexMatch "^(0|[1-9][0-9]{0,2})$" (index $parts 1)) -}}{{- fail $bad -}}{{- end -}}
{{- $prefix := atoi (index $parts 1) -}}
{{- $v6 := contains ":" $addr -}}
{{- $groups := list -}}
{{- if $v6 -}}
{{- if gt $prefix 128 -}}{{- fail $bad -}}{{- end -}}
{{- $halves := splitList "::" $addr -}}
{{- if gt (len $halves) 2 -}}{{- fail $bad -}}{{- end -}}
{{- $left := list -}}
{{- $right := list -}}
{{- if index $halves 0 -}}{{- $left = splitList ":" (index $halves 0) -}}{{- end -}}
{{- if eq (len $halves) 2 -}}{{- if index $halves 1 -}}{{- $right = splitList ":" (index $halves 1) -}}{{- end -}}{{- end -}}
{{- if eq (len $halves) 1 -}}
{{- if ne (len $left) 8 -}}{{- fail $bad -}}{{- end -}}
{{- else if gt (add (len $left) (len $right)) 7 -}}{{- fail $bad -}}{{- end -}}
{{- $words := concat $left $right -}}
{{- range $words -}}
{{- if not (regexMatch "^[0-9a-fA-F]{1,4}$" .) -}}{{- fail $bad -}}{{- end -}}
{{- end -}}
{{- range $left -}}{{- $groups = append $groups (int (printf "0x%s" .)) -}}{{- end -}}
{{- range until (int (sub 8 (len $words))) -}}{{- $groups = append $groups 0 -}}{{- end -}}
{{- range $right -}}{{- $groups = append $groups (int (printf "0x%s" .)) -}}{{- end -}}
{{- else -}}
{{- if gt $prefix 32 -}}{{- fail $bad -}}{{- end -}}
{{- if not (regexMatch "^(0|[1-9][0-9]{0,2})(\\.(0|[1-9][0-9]{0,2})){3}$" $addr) -}}{{- fail $bad -}}{{- end -}}
{{- $octets := list -}}
{{- range splitList "." $addr -}}
{{- if gt (atoi .) 255 -}}{{- fail $bad -}}{{- end -}}
{{- $octets = append $octets (atoi .) -}}
{{- end -}}
{{- $groups = list (add (mul (index $octets 0) 256) (index $octets 1)) (add (mul (index $octets 2) 256) (index $octets 3)) -}}
{{- end -}}
{{- dict "v6" $v6 "p" $prefix "g" $groups | toJson -}}
{{- end -}}

{{/*
stowhouse.cidr.mask: dict "g" groups "p" bits. Returns the groups with every
bit past the first p cleared, as a "."-joined string for comparison.
*/}}
{{- define "stowhouse.cidr.mask" -}}
{{- $pow := list 1 2 4 8 16 32 64 128 256 512 1024 2048 4096 8192 16384 32768 65536 -}}
{{- $p := int .p -}}
{{- $out := list -}}
{{- range $i, $g := .g -}}
{{- $keep := max 0 (min 16 (sub $p (mul $i 16))) -}}
{{- $unit := index $pow (sub 16 $keep) -}}
{{- $out = append $out (mul (div (int $g) $unit) $unit) -}}
{{- end -}}
{{- join "." $out -}}
{{- end -}}

{{/*
stowhouse.upstreamPeers: the ipBlock peers of the upstream egress rule, as
JSON [{"cidr": c, "except": [e, ...]}]. Per cidr c and exception e of the
same family: e inside c (longer prefix) goes in c's except; e disjoint from
c is left out; e equal to or wider than c drops c (no peer, fail-closed).
Networks are compared with host bits masked; values are emitted as written.
*/}}
{{- define "stowhouse.upstreamPeers" -}}
{{- $up := .Values.networkPolicy.egress.upstream -}}
{{- $excepts := list -}}
{{- range $up.except -}}
{{- $excepts = append $excepts (dict "raw" . "net" (include "stowhouse.cidr.parse" (dict "v" . "key" "networkPolicy.egress.upstream.except") | fromJson)) -}}
{{- end -}}
{{- $peers := list -}}
{{- range $up.cidrs -}}
{{- $raw := . -}}
{{- $c := include "stowhouse.cidr.parse" (dict "v" . "key" "networkPolicy.egress.upstream.cidrs") | fromJson -}}
{{- $covered := false -}}
{{- $inside := list -}}
{{- $seen := dict -}}
{{- range $excepts -}}
{{- $e := .net -}}
{{- if eq $e.v6 $c.v6 -}}
{{- $bits := min (int $e.p) (int $c.p) -}}
{{- if eq (include "stowhouse.cidr.mask" (dict "g" $e.g "p" $bits)) (include "stowhouse.cidr.mask" (dict "g" $c.g "p" $bits)) -}}
{{- if gt (int $e.p) (int $c.p) -}}
{{- $key := printf "%s/%d" (include "stowhouse.cidr.mask" (dict "g" $e.g "p" $e.p)) (int $e.p) -}}
{{- if not (hasKey $seen $key) -}}
{{- $_ := set $seen $key true -}}
{{- $inside = append $inside .raw -}}
{{- end -}}
{{- else -}}
{{- $covered = true -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if not $covered -}}
{{- $peers = append $peers (dict "cidr" $raw "except" $inside) -}}
{{- end -}}
{{- end -}}
{{- toJson $peers -}}
{{- end -}}
