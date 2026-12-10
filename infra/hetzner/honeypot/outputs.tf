output "server" {
  description = "The honeypot server: type, location and its public addresses (the A and AAAA records point here)."
  value = {
    name        = hcloud_server.honeypot.name
    type        = hcloud_server.honeypot.server_type
    location    = hcloud_server.honeypot.location
    public_ipv4 = hcloud_server.honeypot.ipv4_address
    public_ipv6 = hcloud_server.honeypot.ipv6_address
  }
}
