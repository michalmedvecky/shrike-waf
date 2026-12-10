terraform {
  required_version = ">= 1.9.0"

  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = "1.71.0"
    }
    time = {
      source  = "hashicorp/time"
      version = "0.14.2"
    }
  }

  # Local state of its own, separate from the ephemeral runs in the parent
  # folder: `scripts/infra down RUN` cannot touch the honeypot, and
  # `scripts/infra honeypot down` cannot touch a run. The state is long-lived
  # and names the server's addresses, so it is kept next to the credentials,
  # not in a checkout: scripts/infra runs `tofu init -reconfigure
  # -backend-config=path=$SHRIKE_INFRA_ENV_DIR/honeypot/terraform.tfstate`.
  # The path below is only the fallback for a bare `tofu` call.
  backend "local" {
    path = "state/terraform.tfstate"
  }
}

# The token comes from HCLOUD_TOKEN in the environment (../README.md).
provider "hcloud" {}
