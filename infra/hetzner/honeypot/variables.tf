variable "ssh_allowed_cidrs" {
  description = "Source networks allowed to reach SSH: the public address of the jump host (scripts/infra uses SHRIKE_HONEYPOT_JUMP, default coppenhagen) as x.x.x.x/32. No default: nothing is opened to the world."
  type        = list(string)

  validation {
    condition     = length(var.ssh_allowed_cidrs) > 0
    error_message = "ssh_allowed_cidrs needs at least one network."
  }
  validation {
    condition     = alltrue([for c in var.ssh_allowed_cidrs : can(cidrhost(c, 0))])
    error_message = "Every entry of ssh_allowed_cidrs must be a CIDR such as 203.0.113.7/32."
  }
  validation {
    condition = alltrue([
      for c in var.ssh_allowed_cidrs : !can(cidrhost(c, 0)) || tonumber(split("/", c)[1]) >= (strcontains(c, ":") ? 48 : 24)
    ])
    error_message = "ssh_allowed_cidrs must name the jump host, not a wide network: at least /24 for IPv4 and /48 for IPv6."
  }
}

variable "ssh_public_key_path" {
  description = "Public key installed for the login user ops. A key of its own, not the agents' key of the ephemeral runs: Hetzner refuses a second project key with the same fingerprint, and the runs register theirs while they exist."
  type        = string
  default     = "~/.ssh/shrike_honeypot_ed25519.pub"
}

variable "location" {
  description = "Hetzner location of the honeypot (the bucket is in nbg1 too)."
  type        = string
  default     = "nbg1"
}

variable "image" {
  description = "Operating system image: Debian 12, the release the internal capture packages are built for."
  type        = string
  default     = "debian-12"
}

variable "server_type" {
  description = "Server type: shared 2 vCPU, 4 GB, 40 GB disk. If Hetzner has no CX23 in the location, use the next size up (cx33)."
  type        = string
  default     = "cx23"
}
