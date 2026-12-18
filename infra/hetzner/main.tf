# Ephemeral machines for one run (README.md). Everything here is created by
# `scripts/infra up <run>` and destroyed by `scripts/infra down <run>`.

resource "time_static" "created" {}

locals {
  subnet = cidrsubnet(var.network_ip_range, 8, 1)

  # Bastion address in the private network: the attack lab takes its time
  # from it (NTP), so it must be known before either server boots.
  bastion_ip = cidrhost(local.subnet, 10)

  labels = {
    "shrike-run"     = var.run
    "shrike-created" = tostring(time_static.created.unix)
  }

  # Servers of each run. `public`: has a public IPv4 (for SSH and outbound
  # traffic); the attack lab has none and is reached through the bastion.
  servers = {
    gate = {
      "shrike-ref-a" = { type = var.ref_server_type, role = "ref", public = true, ip = cidrhost(local.subnet, 11), image = var.image }
      "shrike-ref-b" = { type = var.ref_server_type, role = "ref", public = true, ip = cidrhost(local.subnet, 12), image = var.image }
    }
    benign = {
      "shrike-benign" = { type = var.benign_server_type, role = "benign", public = true, ip = cidrhost(local.subnet, 21), image = var.benign_image }
    }
    # Both Debian 12: the lab runs the capture packages (built for Debian 12
    # and its nginx 1.22.1), and the bastion serves the lab its time and its
    # only route to the internet during setup (README.md "Attack lab
    # isolation"). The lab has no public interface; it reaches the internet
    # only through the bastion's NAT, and only until setup closes that route.
    attack = {
      "shrike-bastion" = { type = var.bastion_server_type, role = "bastion", public = true, ip = local.bastion_ip, image = var.benign_image }
      "shrike-lab"     = { type = var.attack_server_type, role = "attack", public = false, ip = cidrhost(local.subnet, 31), image = var.benign_image }
    }
    # The x86-64 golden check of a model export (training/README.md): the
    # export's files and stage records only, no training data.
    verify = {
      "shrike-x86" = { type = var.verify_server_type, role = "verify", public = true, ip = cidrhost(local.subnet, 41), image = var.image }
    }
  }[var.run]

  ssh_public_key = trimspace(file(pathexpand(var.ssh_public_key_path)))
}

resource "hcloud_network" "run" {
  name     = "shrike-${var.run}"
  ip_range = var.network_ip_range
  labels   = local.labels

  lifecycle {
    precondition {
      condition     = var.run == terraform.workspace
      error_message = "run (${var.run}) must equal the workspace (${terraform.workspace}): use scripts/infra, which keeps one state per run."
    }
  }
}

resource "hcloud_network_subnet" "run" {
  network_id   = hcloud_network.run.id
  type         = "cloud"
  network_zone = "eu-central"
  ip_range     = local.subnet
}

# Attack run only: the private network's route to the internet goes through
# the bastion's NAT. Hetzner delivers every private packet through the
# network gateway, so this route is how the lab reaches the bastion at all.
# The lab uses it only while labs/attack/setup holds a default route, and
# `run attack` turns the bastion's NAT off once setup has finished.
resource "hcloud_network_route" "via_bastion" {
  count       = var.run == "attack" ? 1 : 0
  network_id  = hcloud_network.run.id
  destination = "0.0.0.0/0"
  gateway     = local.bastion_ip

  depends_on = [hcloud_network_subnet.run]
}

# Hetzner rejects a second key with the same fingerprint, so only one run
# can exist at a time (scripts/infra checks this before `up`).
resource "hcloud_ssh_key" "agents" {
  name       = "shrike-agents-${var.run}"
  public_key = local.ssh_public_key
  labels     = local.labels
}

# Servers with a public IPv4: inbound SSH from ssh_allowed_cidrs only,
# everything else inbound dropped. Outbound is open (packages, images).
# Hetzner Cloud Firewalls filter the public interface only; traffic inside
# the private network is not affected.
resource "hcloud_firewall" "ssh" {
  name   = "shrike-${var.run}-ssh"
  labels = local.labels

  rule {
    description = "SSH from the allowed networks"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = var.ssh_allowed_cidrs
  }
}

# Attack lab: denies everything, as a second layer should a public address
# ever be attached (it has none). No inbound rule drops all inbound; once
# any outbound rule exists, all other outbound is dropped, so the single
# rule allows only ICMP to a documentation address (TEST-NET-1) that
# routes nowhere. Applied by label, because a firewall cannot be attached
# directly to a server without a public interface.
resource "hcloud_firewall" "deny_all" {
  count  = var.run == "attack" ? 1 : 0
  name   = "shrike-attack-deny-all"
  labels = local.labels

  rule {
    description     = "Placeholder so that all other outbound is dropped"
    direction       = "out"
    protocol        = "icmp"
    destination_ips = ["192.0.2.1/32"]
  }

  apply_to {
    label_selector = "shrike-run=attack,shrike-role=attack"
  }
}

resource "hcloud_server" "this" {
  for_each = local.servers

  name         = each.key
  server_type  = each.value.type
  image        = each.value.image
  location     = var.location
  ssh_keys     = [hcloud_ssh_key.agents.id]
  labels       = merge(local.labels, { "shrike-role" = each.value.role })
  firewall_ids = each.value.public ? [hcloud_firewall.ssh.id] : []

  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    ssh_public_key = local.ssh_public_key
    role           = each.value.role
    internet       = each.value.public
    network_range  = var.network_ip_range
    bastion_ip     = local.bastion_ip
  })

  public_net {
    ipv4_enabled = each.value.public
    ipv6_enabled = false
  }

  network {
    network_id = hcloud_network.run.id
    ip         = each.value.ip
  }

  depends_on = [hcloud_network_subnet.run, hcloud_firewall.deny_all]
}
