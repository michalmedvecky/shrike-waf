output "servers" {
  description = "Every server of the run: type, public IPv4 (null for the attack lab) and private address."
  value = {
    for name, s in hcloud_server.this : name => {
      type        = s.server_type
      location    = s.location
      public_ipv4 = local.servers[name].public ? s.ipv4_address : null
      private_ip  = local.servers[name].ip
    }
  }
}

output "ssh_config" {
  description = "Entries for ~/.ssh/config (or a file passed with ssh -F). The attack lab is reached through the bastion."
  value = join("", [
    for name, s in hcloud_server.this : <<-EOT
    Host ${name}
      HostName ${local.servers[name].public ? s.ipv4_address : local.servers[name].ip}
      User ops
      IdentityFile ${trimsuffix(var.ssh_public_key_path, ".pub")}
      IdentitiesOnly yes
      ProxyJump ${local.servers[name].public ? "none" : "shrike-bastion"}
      ForwardAgent no
      ForwardX11 no
      ClearAllForwardings yes
      PermitLocalCommand no
    EOT
  ])
}
