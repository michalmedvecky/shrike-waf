# The honeypot (X14, README.md): one long-lived server with decoy web
# applications, reachable from the internet on 80 and 443. Created by
# `scripts/infra honeypot up`, destroyed by `scripts/infra honeypot down`.
# Not part of the ephemeral runs in the parent folder: own state, own SSH
# key, own firewall, no private network, and no `shrike-run` label, so
# `scripts/infra reap` (which deletes resources labelled shrike-run older
# than 12 hours) never sees it.

resource "time_static" "created" {}

locals {
  labels = {
    "shrike-honeypot" = "true"
    "shrike-created"  = tostring(time_static.created.unix)
  }

  ssh_public_key = trimspace(file(pathexpand(var.ssh_public_key_path)))

  # Hetzner's recursive resolvers: the only DNS servers the honeypot may ask.
  dns_resolvers = ["185.12.64.1/32", "185.12.64.2/32", "2a01:4ff:ff00::add:1/128", "2a01:4ff:ff00::add:2/128"]
  # Hetzner's NTP servers (ntp1.hetzner.de, ntp2.hetzner.com,
  # ntp3.hetzner.net): the only time servers; setup points timesyncd at them.
  ntp_servers = [
    "213.239.239.164/32", "213.239.239.165/32", "213.239.239.166/32",
    "2a01:4f8:0:a0a1::2:1/128", "2a01:4f8:0:a112::2:2/128", "2a01:4f8:0:a101::2:3/128",
  ]
  anywhere = ["0.0.0.0/0", "::/0"]
}

resource "hcloud_ssh_key" "honeypot" {
  name       = "shrike-honeypot"
  public_key = local.ssh_public_key
  labels     = local.labels
}

# Addresses of their own, so that `scripts/infra honeypot rebuild` (a new
# server from scratch) keeps them and the DNS records stay valid.
resource "hcloud_primary_ip" "v4" {
  name        = "shrike-honeypot-v4"
  type        = "ipv4"
  location    = var.location
  auto_delete = false
  labels      = local.labels
}

resource "hcloud_primary_ip" "v6" {
  name        = "shrike-honeypot-v6"
  type        = "ipv6"
  location    = var.location
  auto_delete = false
  labels      = local.labels
}

# Hetzner Cloud Firewalls are stateful: replies to allowed traffic pass.
# Inbound: HTTP and HTTPS from anywhere, SSH from the jump host only.
# Outbound: once one outbound rule exists every other outbound packet is
# dropped, so the rules below are the complete list of what the server may
# start. Containers get much less: no outbound at all (labs/honeypot/egress).
resource "hcloud_firewall" "honeypot" {
  name   = "shrike-honeypot"
  labels = local.labels

  rule {
    description = "HTTP from anywhere (decoys, Let's Encrypt HTTP-01)"
    direction   = "in"
    protocol    = "tcp"
    port        = "80"
    source_ips  = local.anywhere
  }
  rule {
    description = "HTTPS from anywhere (decoys)"
    direction   = "in"
    protocol    = "tcp"
    port        = "443"
    source_ips  = local.anywhere
  }
  rule {
    description = "SSH from the jump host only"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = var.ssh_allowed_cidrs
  }

  rule {
    description     = "DNS to Hetzner's resolvers (udp)"
    direction       = "out"
    protocol        = "udp"
    port            = "53"
    destination_ips = local.dns_resolvers
  }
  rule {
    description     = "DNS to Hetzner's resolvers (tcp)"
    direction       = "out"
    protocol        = "tcp"
    port            = "53"
    destination_ips = local.dns_resolvers
  }
  rule {
    description     = "HTTP: Debian mirrors (apt)"
    direction       = "out"
    protocol        = "tcp"
    port            = "80"
    destination_ips = local.anywhere
  }
  rule {
    description     = "HTTPS: Debian security, Docker Hub at setup, Let's Encrypt ACME"
    direction       = "out"
    protocol        = "tcp"
    port            = "443"
    destination_ips = local.anywhere
  }
  rule {
    description     = "NTP to Hetzner's servers"
    direction       = "out"
    protocol        = "udp"
    port            = "123"
    destination_ips = local.ntp_servers
  }
  rule {
    description     = "ICMP (path MTU discovery)"
    direction       = "out"
    protocol        = "icmp"
    destination_ips = local.anywhere
  }
}

resource "hcloud_server" "honeypot" {
  name         = "shrike-honeypot"
  server_type  = var.server_type
  image        = var.image
  location     = var.location
  ssh_keys     = [hcloud_ssh_key.honeypot.id]
  labels       = merge(local.labels, { "shrike-role" = "honeypot" })
  firewall_ids = [hcloud_firewall.honeypot.id]

  # Nothing secret: the user data is readable from the metadata service by
  # anything on the host (containers cannot reach it, labs/honeypot/egress).
  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    ssh_public_key = local.ssh_public_key
  })

  public_net {
    ipv4_enabled = true
    ipv4         = hcloud_primary_ip.v4.id
    ipv6_enabled = true
    ipv6         = hcloud_primary_ip.v6.id
  }
}
