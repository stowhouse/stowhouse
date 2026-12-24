# Manage Stowhouse repositories with Terraform

Deploy a Stowhouse image that supports `file_definitions_enabled` with
PostgreSQL and the admin API enabled. For Helm, configure the public URL and
OIDC using the [UI values](../../charts/stowhouse/examples/ui.yaml) and
layer the [Terraform values](../../charts/stowhouse/examples/terraform.yaml)
last. That overlay clears the chart's sample repositories and rules and
enables runtime provisioning. Create an API credential with the `admin`
scope. See [Helm deployment](../../docs/helm.md) and
[API authentication](../../docs/ui.md).

Install the [Stowhouse provider](https://github.com/stowhouse/terraform-provider-stowhouse)
through your provider distribution or use its documented local build and
development override. Set `STOWHOUSE_ENDPOINT` to the server URL and
`STOWHOUSE_TOKEN` to the API credential, then run `terraform init` and
`terraform apply` with a distributed provider. With a development override,
run `terraform plan` and `terraform apply` directly.

The example creates a minimum-age rule before the npm proxy that references
it. PostgreSQL stores both definitions. You can adopt existing runtime
resources by name with `terraform import stowhouse_rule.min_age min-age` and
`terraform import stowhouse_repository.npm npm`. Review the plan after import.

## Existing file-defined repositories

Before upgrading, add `file_definitions_enabled: true` to the server config
(`config.file_definitions_enabled: true` in Helm values) if it still contains
repositories or policy rules. Stowhouse rejects those definitions without the
flag. Chart 0.4.0 enables the flag when Helm values omit it.

Server settings such as storage, authentication, and policy cache
settings still belong in the server config.

File-defined names are reserved while the definitions are loaded. For a
same-name migration, plan a maintenance window. Prepare Terraform resources
with equivalent settings, remove the file definitions and redeploy, then
apply Terraform. Move repositories that refer to the migrated rules along
with those rules. Check that every replica sees the new configuration before
reopening traffic. Keep the flag enabled for any remaining file definitions,
including settings that require access to server-local files or environment
variables.

## How this example is tested

`make e2e-terraform TERRAFORM_PROVIDER_DIR=<checkout of the provider>`
builds the provider from that checkout and has the pinned `terraform`
apply [main.tf](main.tf), unchanged, to a Stowhouse built from this
repository (`test/e2e/terraform_test.go`): apply, a plan with a `viewer`
token, a change and a deletion made outside Terraform, the two imports
above and destroy. It then runs the provider's own acceptance tests
against a second server. `.github/workflows/terraform-acceptance.yml` runs
it weekly and on demand for any ref of the provider.

The API returns a duration in Go's form, so `min_age = "7d"` is stored and
read back as `168h0m0s`. After an import the first plan may therefore show
`min_age` as an update in place; it never shows a create or a destroy, and
the plan after one apply is empty.
