### Variables reference and examples

All variables live under `group_vars/all.yml` (or per‑site). Secrets should be stored in Ansible Vault.

#### Controller
```yaml
omada_controller_url: "https://omada.example.local"
omada_site: "Default"
omada_username: "{{ vault_omada_username }}"
omada_password: "{{ vault_omada_password }}"
verify_ssl: true
```

#### VLANs / Networks
```yaml
# Minimal configuration (using defaults)
vlans:
  - id: 10
    name: "Trusted"
    subnet: "192.168.10.0/24"
    dhcp_enabled: true

  - id: 20
    name: "IoT"
    subnet: "192.168.20.0/24"
    dhcp_enabled: true

# Full configuration (with optional fields)
vlans:
  - id: 10
    name: "Trusted"
    subnet: "192.168.10.0/24"
    dhcp_enabled: true
    dhcp_range_start: "192.168.10.101"  # Optional, default: .1
    dhcp_range_end: "192.168.10.254"    # Optional, default: .254
    dns_servers:                         # Optional, default: auto DNS
      - "8.8.8.8"
      - "8.8.4.4"
    lease_time: 300                      # Optional, default: 120 minutes

# Notes:
# - Subnet format: Both "192.168.10.0/24" and "192.168.10.1/24" work
#   The role converts either format to gatewaySubnet "192.168.10.1/24" for the API
#   Recommended: use standard network notation (192.168.10.0/24)
# - DHCP range defaults to .1 - .254 if not specified
# - DNS servers: if specified, uses manual DNS mode; if omitted, uses controller's auto DNS
# - Lease time in minutes, default 120
# - The gateway is always .1 of the subnet
# - `domain` is accepted but ignored; other keys (e.g. `default`) are not read, but omada-api keeps them
# - Auto-cleanup deletes networks missing here, never VLAN 1 or the primary network
# - Devices (`network`) and firewall rules (`source_vlans`, `*_networks`) must refer to VLANs listed here when
#   managed through omada-api
```

#### Switch ports (omada-api only; the playbooks ignore it)
```yaml
switch_ports:
  - name: "core-switch"        # device with `type: switch` and `mac`
    ports:
      - port: 3                # required; the other fields are managed only when listed
        label: "PC"
        native: "Trusted"
        tagged: none           # none | all | ["IoT", "Guest"]
        poe: true
```
See [service/README.md](../service/README.md#switch-ports) for what is refused.

#### Wi‑Fi (single SSID, default VLAN Guests)
```yaml
wifi:
  ssid: "Home"
  default_vlan: 30
  security:
    mode: wpa2          # wpa2 | wpa3 | wpa2_wpa3
    passphrase: "{{ vault_wifi_passphrase }}"
  client_isolation: true
```

#### Firewall ACL rules
```yaml
firewall_acl_rules:            # order within each acl_type = evaluation order
  - name: "Block-IoT-to-Trusted"
    acl_type: gateway          # gateway | switch | eap; names are unique per type
    action: deny               # allow | deny
    enabled: true
    protocols: [all]
    source_type: network       # network | ip_group | ip_address_group | ip_port_group
    source_vlans: [20]
    destination_type: network  # ... | gateway_management
    destination_vlans: [10]
    direction: {lan_to_lan: true, lan_to_wan: false}
    enable_logging: true
    # bidirectional: only false is accepted - write the reverse rule explicitly
    # mirror: false            # omada-api service only (EAP/switch mirroring warning); the role ignores it

  - name: "Allow-Guest-to-DNS"
    acl_type: gateway
    action: allow
    source_type: network
    source_vlans: [30]
    destination_type: ip_group               # IP group or IP-Port group, detected by name
    destination_ip_groups: ["DNS-Service"]
    direction: {lan_to_lan: false, lan_to_wan: true}   # both true is refused on gateway rules
```
See `examples/inventories/example/group_vars/all/security_firewall.yml.example` and `schemas/firewall.schema.json`.

#### WireGuard (router‑hosted)
```yaml
wireguard:
  enabled: false
  listen_port: 51820
  subnet: "10.8.0.0/24"
  peers:
    - name: laptop
      public_key: "<fill>"
      allowed_ips: ["10.8.0.2/32"]
```

#### PPSK (Private Pre-Shared Key) Profiles
```yaml
ppsk_profiles:
  - name: "Home-PPSK"
    entries:
      - name: "Trusted-Devices"
        psk: "TrustedPass123!"
        vlan: "10"
      - name: "IoT-Devices"
        psk: "IoTPass123!"
        vlan: "20"
      - name: "Guest-Access"
        psk: "GuestPass123!"
        vlan: "30"
```
`vlan` is a VLAN name or number (omitted = no VLAN). A profile is rewritten only when an entry (name, password or
VLAN) differs from the controller.

#### WiFi with PPSK
```yaml
wifi_ssids:
  # Regular SSID with single password
  - name: "MyNetwork"
    security: "wpa2_personal"
    password: "wifi-password"
    vlan: 10

  # PPSK SSID with multiple passwords
  - name: "MyNetwork-PPSK"
    ppsk_profile: "Home-PPSK"  # Different passwords assign to different VLANs
    enabled: true
    guest_network: true
```
`vlan` is a VLAN id (an inventory VLAN). `band`, `security` and `default_network` are accepted but not used: the role
sets security 4 / band 2.4+5 GHz for PPSK and security 3 / band 2.4+5+6 GHz otherwise (omada-api warns when the
inventory says something else). An SSID is rewritten only when it differs from the controller, passphrase included.

#### IP Groups
```yaml
ip_groups:
  # Using device references (recommended)
  - name: "Internal-Servers"
    description: "Critical internal servers"
    devices:
      - server-01
      - nas-storage
      - home-assistant

  # Using direct addresses (for external IPs)
  - name: "DNS-servers"
    description: "Public DNS servers"
    addresses:
      - "8.8.8.8/32"
      - "1.1.1.1/32"

  # Mixed: both devices and addresses
  - name: "Management"
    description: "Management devices and external admin IPs"
    devices:
      - server-01
    addresses:
      - "203.0.113.10/32"
```

#### NAT Port Forwarding
```yaml
port_forward_rules:
  # Default: applies to all active WANs
  - name: "web-server-http"
    enabled: true
    external_port: "80"
    forward_device: "server-01"  # Device from infra_devices.yml (recommended)
    forward_port: "8080"
    protocol: tcp
    description: "Public HTTP - accessible from all WANs"

  # Specific WAN (single)
  - name: "game-server"
    enabled: true
    external_port: "27015"
    forward_device: "server-01"
    forward_port: "27015"
    protocol: udp
    wan_interfaces: ["WAN2"]  # Apply to specific WAN
    description: "Game server on secondary WAN"

  # Multiple WANs
  - name: "multi-wan-service"
    enabled: true
    external_port: "8443"
    forward_device: "server-01"
    forward_port: "443"
    protocol: tcp
    wan_interfaces: ["SFP WAN/LAN1", "WAN2"]  # Multiple WANs
    description: "Service accessible via both WANs"

# Optional guard: enabled rules may only expose these external ports
# (the run fails instead of opening anything else).
omada_port_forward_allowed_external_ports: ["80", "443"]
```

#### Multicast/Bonjour forwarding
```yaml
multicast_forwarding:
  enabled: true
  rule_name: "mDNS forward"            # optional (default); the rule is found by this name
  service_networks: ["IoT"]            # VLAN names where the services are
  client_networks: ["Trusted", "Guest"]  # VLAN names where the clients are
  profile_ids: ["buildIn-1", "buildIn-2"]  # optional; default buildIn-1 .. buildIn-10 (all built-in services)

# - One gateway mDNS rule: created when missing, updated when it differs, never deleted
# - `enabled: false` (or removing the key) leaves the controller's rule alone
# - Network names must be VLANs of the controller (or of `vlans` when managed through omada-api)
```
