variable "run" {
  description = "Which run to create: gate (reference pair), benign (benign traffic lab), attack (attack lab and its bastion) or verify (x86-64 golden check of a model export). Must equal the workspace name."
  type        = string

  validation {
    condition     = contains(["gate", "benign", "attack", "verify"], var.run)
    error_message = "run must be gate, benign, attack or verify."
  }
}

variable "ssh_allowed_cidrs" {
  description = "Source networks allowed to reach SSH on the public IPv4 addresses, for example the laptop's public address as x.x.x.x/32. No default: nothing is opened to the world."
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
    condition     = alltrue([for c in var.ssh_allowed_cidrs : !can(cidrhost(c, 0)) || tonumber(split("/", c)[1]) >= 8])
    error_message = "ssh_allowed_cidrs must not open SSH to the world (no 0.0.0.0/0, ::/0 or prefix shorter than /8)."
  }
}

variable "ssh_public_key_path" {
  description = "Public key installed for the user shrike (and registered as the project's SSH key for this run)."
  type        = string
  default     = "~/.ssh/shrike_agents_ed25519.pub"
}

variable "location" {
  description = "Hetzner location of every server of the run."
  type        = string
  default     = "nbg1"
}

variable "image" {
  description = "Operating system image of every server except the benign lab (benign_image)."
  type        = string
  default     = "ubuntu-24.04"
}

variable "benign_image" {
  description = "Image of the benign lab server: Debian 12, the release the internal capture packages are built for (labs/benign/README.md)."
  type        = string
  default     = "debian-12"
}

variable "ref_server_type" {
  description = "Type of the two reference servers (gate run). CCX: dedicated vCPUs, spec 11.4."
  type        = string
  default     = "ccx33"
}

variable "benign_server_type" {
  description = "Type of the benign traffic lab server."
  type        = string
  default     = "ccx33"
}

variable "attack_server_type" {
  description = "Type of the attack lab server. Needs at least 16 GB: it runs several deliberately vulnerable applications (two of them Java) plus the pinned tools and ZAP at once (labs/attack/README.md)."
  type        = string
  default     = "ccx33"
}

variable "verify_server_type" {
  description = "Type of the x86-64 server of the verify run (golden check of a model export): dedicated AMD vCPUs, enough to build shrike_core in a few minutes."
  type        = string
  default     = "ccx23"
}

variable "bastion_server_type" {
  description = "Type of the attack run's bastion: the cheapest type is enough."
  type        = string
  default     = "cx23"
}

variable "network_ip_range" {
  description = "Range of the run's private network."
  type        = string
  default     = "10.68.0.0/16"
}
