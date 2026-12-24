terraform {
  required_providers {
    stowhouse = {
      source = "stowhouse/stowhouse"
    }
  }
}

# Set STOWHOUSE_ENDPOINT and STOWHOUSE_TOKEN in the environment.
provider "stowhouse" {}

resource "stowhouse_rule" "min_age" {
  name    = "min-age"
  type    = "min-age"
  min_age = "7d"
}

resource "stowhouse_repository" "npm" {
  name   = "npm"
  format = "npm"
  type   = "proxy"

  upstream = {
    url = "https://registry.npmjs.org"
  }

  policy = [stowhouse_rule.min_age.name]
}
