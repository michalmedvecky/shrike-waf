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

  # Local state, one workspace per run: state/<run>/terraform.tfstate
  # (gitignored). No remote backend yet: every run is created and destroyed
  # from the product owner's laptop by scripts/infra.
  backend "local" {
    workspace_dir = "state"
  }
}

# The token comes from HCLOUD_TOKEN in the environment (README.md).
provider "hcloud" {}
