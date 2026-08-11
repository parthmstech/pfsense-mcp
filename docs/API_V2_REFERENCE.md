# pfSense MCP — v2 API Reference

Generated from the source tree (branch `v2-port`). Targets the REST API **v2** contract (`/api/v2/`, pfSense CE 2.8+/24.x, pfSense-pkg-RESTAPI 2.x).

**236 tools across 17 modules.**

## Conventions

- Auth: `X-API-Key: <single opaque key>` header (or basic auth).
- Envelope: `{"status","code","message","data","response_id","_links"}` — the client unwraps `data`.
- Targeting: DELETE `?id=` / `?parent_id=`+`id=`, PATCH `id` in body, POST creates, plural paths GET lists. No trailing slashes.
- Pagination: `limit`/`offset` (limit=0 = all). The client fetches all pages up to `PFSENSE_MAX_PAGES`.
- Destructive tools require `confirm=True`; the client takes a config backup first (`cat /cf/conf/config.xml` via command_prompt).

## System (28)

**Endpoints:** `/status/system`, `/system/version`, `/system/hostname`, `/system/dns`, `/system/tunable(s)`, `/system/package(s)`, `/system/package/available`, `/diagnostics/arp_table`, `/diagnostics/table(s)`, `/system/restapi/settings`, `/status/logs/packages/restapi`, `/system/restapi/version`, `/system/notifications/email_settings`, `/system/console`, `/diagnostics/reboot`, `/diagnostics/halt_system`

| Tool | Description |
|---|---|
| `get_system_info()` | Get detailed pfSense system information (platform, hardware, uptime, load). |
| `get_system_version()` | Get the pfSense version and product information. |
| `get_system_uptime()` | Get pfSense system uptime. |
| `get_system_hostname()` | Get the pfSense hostname. |
| `reboot_system(confirm=False)` | Reboot the pfSense router. Requires confirm=True. |
| `update_system_hostname(hostname)` | Update the pfSense hostname. |
| `update_system_dns(servers, domain=None, search=None)` | Update the system DNS server settings. |
| `add_dns_server(server)` | Add a DNS server to the system DNS settings. |
| `delete_dns_server(server, confirm=False)` | Remove a DNS server from the system DNS settings. Requires confirm=True. |
| `list_tunables()` | List all system tunables (sysctl overrides). |
| `create_tunable(name, value, description=None)` | Create a system tunable (sysctl override). |
| `update_tunable(tunable_id, value, description=None)` | Update an existing system tunable. |
| `delete_tunable(tunable_id, confirm=False)` | Delete a system tunable. Requires confirm=True. |
| `list_packages()` | List installed pfSense packages. |
| `install_package(package, confirm=False)` | Install a pfSense package. Requires confirm=True. |
| `delete_package(package, confirm=False)` | Remove a pfSense package. Requires confirm=True. |
| `list_arp_table()` | List the system ARP table. |
| `delete_arp_entry(ip, confirm=False)` | Delete an ARP table entry. Requires confirm=True. |
| `get_system_table()` | Get the system tables (e.g. sshlockout, virusprot). |
| `get_api_settings()` | Get the pfSense REST API configuration. |
| `update_api_settings(fields=None, confirm=False)` | Update the pfSense REST API configuration. |
| `get_api_errors()` | Get the pfSense REST API error library. |
| `get_api_version()` | Get the pfSense REST API version. |
| `get_email_notifications()` | Get the email notification settings. |
| `update_email_notifications(fields=None)` | Update the email notification settings. |
| `get_console_settings()` | Get the console settings. |
| `update_console_settings(fields=None)` | Update the console settings. |
| `halt_system(confirm=False)` | Shut down the pfSense router. Requires confirm=True. |

## Interfaces (21)

**Endpoints:** `/interface(s)`, `/interface/vlan(s)`, `/interface/bridge(s)`, `/interface/group(s)`, `/interface/available_interfaces`, `/interface/apply`, `/status/interfaces`

| Tool | Description |
|---|---|
| `list_interfaces()` | List all pfSense interfaces with their configuration. |
| `get_interface(interface)` | Get configuration for a single interface (e.g. 'wan', 'lan', 'opt1'). |
| `get_interface_statistics(interface)` | Get traffic statistics for an interface (bytes in/out, packets, errors). |
| `get_interface_status(interface)` | Get the current operational status of an interface (up/down, IP, MAC). |
| `list_available_interfaces()` | List all physical interfaces available for assignment. |
| `create_interface(if_name, fields=None)` | Create a new interface on an unused physical NIC. |
| `update_interface(if_name, fields=None)` | Update an existing interface. Only provided fields are changed. |
| `delete_interface(if_name, confirm=False)` | Delete an interface assignment. Requires confirm=True. |
| `apply_interface_changes()` | Apply pending interface changes to the running config. |
| `list_vlans()` | List all configured VLANs. |
| `create_vlan(if_name, tag, fields=None)` | Create a VLAN on a parent interface. |
| `update_vlan(vlan_id, fields=None)` | Update an existing VLAN. Only provided fields are changed. |
| `delete_vlan(vlan_id, confirm=False)` | Delete a VLAN. Requires confirm=True. |
| `list_bridges()` | List all configured interface bridges. |
| `create_bridge(if_name, members, fields=None)` | Create an interface bridge. |
| `update_bridge(bridge_id, fields=None)` | Update an existing interface bridge. Only provided fields are changed. |
| `delete_bridge(bridge_id, confirm=False)` | Delete an interface bridge. Requires confirm=True. |
| `list_interface_groups()` | List all configured interface groups. |
| `create_interface_group(name, members, fields=None)` | Create an interface group. |
| `update_interface_group(group_id, fields=None)` | Update an existing interface group. Only provided fields are changed. |
| `delete_interface_group(group_id, confirm=False)` | Delete an interface group. Requires confirm=True. |

## Firewall (22)

**Endpoints:** `/firewall/rule(s)`, `/firewall/apply`, `/firewall/state(s)`, `/firewall/states/size`, `/firewall/schedule(s)`, `/time_range(s)`, `/firewall/virtual_ip(s)`, `/virtual_ip/apply`

| Tool | Description |
|---|---|
| `list_firewall_rules(interface=None)` | List firewall rules, optionally filtered by interface (wan/lan/optN). |
| `get_firewall_rule(rule_id)` | Get a single firewall rule by its ID. |
| `create_firewall_rule(interface, action='pass', protocol=None, source=None, destination=None, description=None, log=False, ipprotocol='inet', srcport='any', dstport='any')` | Create a firewall rule. |
| `update_firewall_rule(rule_id, action=None, protocol=None, source=None, destination=None, description=None, log=None, srcport=None, dstport=None)` | Update an existing firewall rule. Only provided fields are changed. |
| `delete_firewall_rule(rule_id, confirm=False)` | Delete a firewall rule. Requires confirm=True. |
| `apply_firewall_changes()` | Apply pending firewall rule changes to the running config. |
| `flush_firewall_rules(confirm=False)` | Delete all firewall rules. Requires confirm=True. |
| `sort_firewall_rules(field, option='natural', dry_run=False)` | Sort existing firewall rules by a rule field. |
| `get_firewall_states()` | List the current firewall states table. |
| `delete_firewall_states(confirm=False, reset=True, source=None, destination=None)` | Delete firewall states. Requires confirm=True. |
| `get_firewall_states_size()` | Get the maximum number of firewall state entries. |
| `update_firewall_states_size(maximumstates)` | Update the maximum number of firewall state entries. |
| `list_schedules()` | List all firewall schedules. |
| `create_schedule(name, timerange, description=None)` | Create a firewall schedule. |
| `update_schedule(name, description=None, timerange=None)` | Update an existing firewall schedule. Only provided fields change. |
| `delete_schedule(name, confirm=False)` | Delete a firewall schedule. Requires confirm=True. |
| `add_schedule_time_range(name, hour, day=None, month=None, position=None, rangedescr=None)` | Add a time range to a firewall schedule. |
| `delete_schedule_time_range(name, time_range_id, confirm=False)` | Delete a time range from a firewall schedule. Requires confirm=True. |
| `list_virtual_ips()` | List all virtual IPs. |
| `create_virtual_ip(mode, interface, subnet, vhid=None, advskew=None, advbase=None, password=None, description=None, noexpand=None)` | Create a virtual IP. |
| `update_virtual_ip(vip_id, mode=None, interface=None, subnet=None, vhid=None, advskew=None, advbase=None, password=None, description=None, noexpand=None)` | Update an existing virtual IP. Only provided fields change. |
| `delete_virtual_ip(vip_id, confirm=False)` | Delete a virtual IP. Requires confirm=True. |

## NAT (13)

**Endpoints:** `/firewall/nat/port_forward(s)`, `/one_to_one/mapping(s)`, `/outbound/mapping(s)`, `/outbound/mode`

| Tool | Description |
|---|---|
| `list_nat_rules()` | List all NAT rules (port forwards, outbound, 1:1). |
| `create_nat_rule(interface, destination, target, protocol='tcp', source='any', source_port='any', destination_port=None, target_port=None, description=None)` | Create a NAT port-forward rule. |
| `delete_nat_rule(rule_id, confirm=False)` | Delete a NAT rule. Requires confirm=True. |
| `list_one_to_one_rules()` | List all NAT 1:1 mappings. |
| `create_one_to_one_rule(interface, external, internal, source='any', description=None, disabled=False, nobinat=False, natreflection=None, top=False)` | Create a NAT 1:1 mapping. |
| `update_one_to_one_rule(rule_id, interface=None, external=None, internal=None, source=None, description=None, disabled=None, nobinat=None, natreflection=None, top=None)` | Update an existing NAT 1:1 mapping. Only provided fields change. |
| `delete_one_to_one_rule(rule_id, confirm=False)` | Delete a NAT 1:1 mapping. Requires confirm=True. |
| `get_outbound_nat()` | Get the outbound NAT settings. |
| `update_outbound_nat(mode, apply=False)` | Update the outbound NAT mode. |
| `list_outbound_mappings()` | List all outbound NAT mappings. |
| `create_outbound_mapping(interface, source, destination, target, protocol='any', natport=None, description=None, disabled=False, nonat=False, top=False)` | Create an outbound NAT mapping. |
| `update_outbound_mapping(mapping_id, interface=None, source=None, destination=None, target=None, protocol=None, natport=None, description=None, disabled=None, nonat=None, top=None)` | Update an existing outbound NAT mapping. Only provided fields change. |
| `delete_outbound_mapping(mapping_id, confirm=False)` | Delete an outbound NAT mapping. Requires confirm=True. |

## Aliases (9)

**Endpoints:** `/firewall/alias(es)`, `/firewall/advanced_settings`

| Tool | Description |
|---|---|
| `list_aliases()` | List all firewall aliases (host, network, port). |
| `get_alias(alias_id)` | Get a single alias by name or ID. |
| `create_alias(name, address, type='host', description=None)` | Create a firewall alias. |
| `update_alias(alias_id, address=None, description=None)` | Update an existing alias. Only provided fields are changed. |
| `delete_alias(alias_id, confirm=False)` | Delete an alias. Requires confirm=True. |
| `get_alias_advanced()` | Get the advanced alias settings. |
| `update_alias_advanced(aliasesresolveinterval=None, checkaliasesurlcert=None)` | Update the advanced alias settings. Only provided fields change. |
| `add_alias_entry(alias, address, detail=None)` | Add address entries to an existing alias. |
| `delete_alias_entry(alias, address, confirm=False)` | Remove an address entry from an alias. Requires confirm=True. |

## DHCP (10)

**Endpoints:** `/services/dhcp_server(s)`, `/static_mapping(s)`, `/custom_option(s)`, `/dhcp_server/apply`, `/status/dhcp_server/leases`, `/status/service` (dhcpd)

| Tool | Description |
|---|---|
| `list_dhcp_leases()` | List all current DHCP leases. |
| `list_dhcp_reservations(interface='lan')` | List DHCP static reservations (MAC-to-IP mappings) on an interface. |
| `create_dhcp_reservation(interface, mac, ip_address, hostname=None, description=None)` | Create a DHCP static reservation. |
| `delete_dhcp_reservation(reservation_id, interface='lan', confirm=False)` | Delete a DHCP static reservation. Requires confirm=True. |
| `get_dhcpd_settings(interface='lan')` | Get the DHCP Server (dhcpd) configuration for an interface. |
| `update_dhcpd_settings(interface='lan', fields=None)` | Update the DHCP Server (dhcpd) configuration for an interface. |
| `add_dhcpd_option(interface, option, value, type='text')` | Set a custom DHCP option on an interface. |
| `start_dhcpd(interface='lan')` | Start the DHCP Server (dhcpd) service on an interface. |
| `stop_dhcpd(interface='lan', confirm=False)` | Stop the DHCP Server (dhcpd) service on an interface. Requires confirm=True. |
| `restart_dhcpd(interface='lan', confirm=False)` | Restart the DHCP Server (dhcpd) service on an interface. Requires confirm=True. |

## DNS (23)

**Endpoints:** `/system/dns`, `/services/dns_resolver/settings`, `/host_override(s)`, `/access_list(s)`, `/apply`, `/services/dns_forwarder/host_override(s)`

| Tool | Description |
|---|---|
| `get_dns_settings()` | Get the system DNS server settings (upstream DNS servers, domain). |
| `get_dns_resolver()` | Get the DNS Resolver (Unbound) configuration. |
| `update_dns_settings(servers, domain=None, search=None)` | Update the system DNS server settings. |
| `update_dns_resolver(fields=None)` | Update DNS Resolver (Unbound) settings. |
| `apply_dns_resolver()` | Apply pending DNS Resolver (Unbound) configuration changes. |
| `apply_dns_forwarder()` | Apply pending DNS Forwarder (dnsmasq) configuration changes. |
| `list_dnsmasq_host_overrides()` | List DNS Forwarder (dnsmasq) host overrides. |
| `create_dnsmasq_host_override(host, ip, domain, fields=None)` | Create a DNS Forwarder (dnsmasq) host override. |
| `update_dnsmasq_host_override(override_id, fields=None)` | Update a DNS Forwarder (dnsmasq) host override. |
| `delete_dnsmasq_host_override(override_id, confirm=False)` | Delete a DNS Forwarder (dnsmasq) host override. Requires confirm=True. |
| `add_dnsmasq_host_override_alias(override_id, host, domain=None)` | Add an alias to a DNS Forwarder (dnsmasq) host override. |
| `list_unbound_host_overrides()` | List DNS Resolver (Unbound) host overrides. |
| `create_unbound_host_override(host, ip, domain, fields=None)` | Create a DNS Resolver (Unbound) host override. |
| `update_unbound_host_override(override_id, fields=None)` | Update a DNS Resolver (Unbound) host override. |
| `delete_unbound_host_override(override_id, confirm=False)` | Delete a DNS Resolver (Unbound) host override. Requires confirm=True. |
| `add_unbound_host_override_alias(override_id, host, domain=None)` | Add an alias to a DNS Resolver (Unbound) host override. |
| `flush_unbound_host_overrides(confirm=False)` | Remove all DNS Resolver (Unbound) host overrides. Requires confirm=True. |
| `list_unbound_access_lists()` | List DNS Resolver (Unbound) access lists. |
| `create_unbound_access_list(name, aclaction, row, fields=None)` | Create a DNS Resolver (Unbound) access list. |
| `update_unbound_access_list(list_id, fields=None)` | Update a DNS Resolver (Unbound) access list. |
| `delete_unbound_access_list(list_id, confirm=False)` | Delete a DNS Resolver (Unbound) access list. Requires confirm=True. |
| `add_unbound_access_list_row(list_id, row, mask, fields=None)` | Add a network row to a DNS Resolver (Unbound) access list. |
| `delete_unbound_access_list_row(list_id, row_id, confirm=False)` | Delete a row from a DNS Resolver (Unbound) access list. Requires confirm=True. |

## Routing (12)

**Endpoints:** `/routing/gateway(s)`, `/routing/gateway/default`, `/routing/static_route(s)`, `/routing/apply`, `/status/gateways`

| Tool | Description |
|---|---|
| `list_gateways()` | List all configured gateways. |
| `get_gateway_status()` | Get the current status of all gateways (up/down, latency, loss). |
| `list_routes()` | List the configured static routes (not the live routing table). |
| `create_gateway(name, interface, gateway, fields=None)` | Create a gateway. |
| `update_gateway(gateway_id, fields=None)` | Update an existing gateway. Only provided fields are changed. |
| `delete_gateway(gateway_id, confirm=False)` | Delete a gateway. Requires confirm=True. |
| `set_default_gateway(gateway)` | Set the IPv4 default gateway. |
| `get_gateway_detail(gateway)` | Get detailed configuration for a single gateway. |
| `create_static_route(network, gateway, fields=None)` | Create a static route. |
| `update_static_route(route_id, fields=None)` | Update an existing static route. Only provided fields are changed. |
| `delete_static_route(route_id, confirm=False)` | Delete a static route. Requires confirm=True. |
| `apply_routing_changes()` | Apply pending routing changes to the running config. |

## Diagnostics (5)

**Endpoints:** `/diagnostics/ping`, `/diagnostics/command_prompt`, `/services/wake_on_lan/send`

| Tool | Description |
|---|---|
| `ping(host, count=4)` | Ping a host from the pfSense router. |
| `traceroute(host, max_hops=20)` | Run a traceroute from the pfSense router to a host. |
| `dns_lookup(host)` | Perform a DNS lookup for a hostname from the pfSense router. |
| `wol_send(mac, interface)` | Send a Wake-on-LAN (WOL) magic packet to a host. |
| `run_command(shell_cmd, confirm=False)` | Run an arbitrary shell command on the pfSense firewall. Requires confirm=True. |

## Services (15)

**Endpoints:** `/status/services`, `/status/service`, `/services/service_watchdog(s)`, `/services/ssh`

| Tool | Description |
|---|---|
| `list_services()` | List all pfSense services and their status. |
| `get_service_status(service)` | Get the status of a single service (e.g. 'dhcpd', 'unbound', 'sshd'). |
| `restart_service(service, confirm=False)` | Restart a pfSense service. Requires confirm=True. |
| `start_service(service=None, confirm=False)` | Start a pfSense service. |
| `stop_service(service=None, confirm=False)` | Stop a pfSense service. Requires confirm=True. |
| `get_service_watchdog()` | Get the Service Watchdog configuration. |
| `update_service_watchdog(fields=None)` | Update the Service Watchdog configuration. |
| `get_sshd_settings()` | Get the Secure Shell (sshd) configuration. |
| `update_sshd_settings(fields=None)` | Update the Secure Shell (sshd) configuration. |
| `restart_syslogd(confirm=False)` | Restart the System Logger (syslogd) service. Requires confirm=True. |
| `start_syslogd()` | Start the System Logger (syslogd) service. |
| `stop_syslogd(confirm=False)` | Stop the System Logger (syslogd) service. Requires confirm=True. |
| `restart_dpinger(confirm=False)` | Restart the Gateway Monitoring (dpinger) service. Requires confirm=True. |
| `start_dpinger()` | Start the Gateway Monitoring (dpinger) service. |
| `stop_dpinger(confirm=False)` | Stop the Gateway Monitoring (dpinger) service. Requires confirm=True. |

## WireGuard (10)

**Endpoints:** `/vpn/wireguard/tunnel(s)`, `/peer(s)`, `/settings`, `/apply`, `/status/wireguard/tunnels`, `/status/wireguard/peers`

| Tool | Description |
|---|---|
| `list_wireguard_tunnels()` | List all WireGuard tunnels (private keys redacted). |
| `get_wireguard_tunnel(name)` | Get a single WireGuard tunnel by name (private key redacted). |
| `create_wireguard_tunnel(name, addresses, port='51820', privatekey=None, publickey=None, mtu='', descr='', enabled=True)` | Create a WireGuard tunnel. |
| `update_wireguard_tunnel(name, fields=None)` | Update an existing WireGuard tunnel. Only provided fields are changed. |
| `delete_wireguard_tunnel(name, confirm=False)` | Delete a WireGuard tunnel and its peers. Requires confirm=True. |
| `list_wireguard_peers()` | List all WireGuard peers (preshared keys redacted). |
| `get_wireguard_peer(publickey)` | Get a single WireGuard peer by public key (preshared key redacted). |
| `create_wireguard_peer(tunnel, publickey, allowedips, endpoint='', port='', presharedkey='', keepalive='', descr='', enabled=True)` | Create a WireGuard peer. |
| `update_wireguard_peer(publickey, fields=None)` | Update an existing WireGuard peer. Only provided fields are changed. |
| `delete_wireguard_peer(publickey, confirm=False)` | Delete a WireGuard peer. Requires confirm=True. |

## Certificates (10)

**Endpoints:** `/system/certificate(s)`, `/system/certificate_authorit(y/ies)`, `/system/crl(s)`, `/crl/revoked_certificate`

| Tool | Description |
|---|---|
| `list_cas()` | List all certificate authorities (CAs). |
| `create_ca(name, fields=None)` | Create or import a certificate authority. |
| `delete_ca(ca_id, confirm=False)` | Delete a certificate authority. Requires confirm=True. |
| `list_certificates()` | List all certificates. |
| `create_certificate(name, fields=None)` | Create or import a certificate. |
| `update_certificate(cert_id, fields=None)` | Update an existing certificate. |
| `delete_certificate(cert_id, confirm=False)` | Delete a certificate. Requires confirm=True. |
| `list_crls()` | List all certificate revocation lists (CRLs). |
| `create_crl(name, fields=None)` | Create a certificate revocation list. |
| `delete_crl(crl_id, confirm=False)` | Delete a certificate revocation list. Requires confirm=True. |

## Users (19)

**Endpoints:** `/user(s)`, `/user/group(s)`, `/user/auth_server(s)`

| Tool | Description |
|---|---|
| `list_users()` | List all local users. |
| `create_user(username, password, fields=None)` | Create a local user. |
| `update_user(user_id, fields=None)` | Update an existing user. |
| `delete_user(user_id, confirm=False)` | Delete a local user. Requires confirm=True. |
| `list_groups()` | List all user groups. |
| `create_group(name, fields=None)` | Create a user group. |
| `update_group(group_id, fields=None)` | Update an existing user group. |
| `delete_group(group_id, confirm=False)` | Delete a user group. Requires confirm=True. |
| `add_group_member(group_id, user_id, confirm=False)` | Assign a user to a group. Requires confirm=True. |
| `delete_group_member(group_id, user_id, confirm=False)` | Remove a user from a group. Requires confirm=True. |
| `add_user_privilege(user_id, privilege, confirm=False)` | Grant a privilege to a user. Requires confirm=True. |
| `delete_user_privilege(user_id, privilege, confirm=False)` | Remove a privilege from a user. Requires confirm=True. |
| `list_auth_servers()` | List all authentication servers. |
| `list_ldap_servers()` | List all LDAP authentication servers. |
| `create_ldap_server(fields=None)` | Create an LDAP authentication server. |
| `delete_ldap_server(ldap_id, confirm=False)` | Delete an LDAP authentication server. Requires confirm=True. |
| `list_radius_servers()` | List all RADIUS authentication servers. |
| `create_radius_server(fields=None)` | Create a RADIUS authentication server. |
| `delete_radius_server(radius_id, confirm=False)` | Delete a RADIUS authentication server. Requires confirm=True. |

## NTP (8)

**Endpoints:** `/services/ntp/settings`, `/services/ntp/time_server(s)`, `/status/service` (ntpd)

| Tool | Description |
|---|---|
| `get_ntp_settings()` | Get the NTP (ntpd) service configuration. |
| `update_ntp_settings(fields=None)` | Update the NTP (ntpd) service configuration. |
| `list_time_servers()` | List the NTP time servers. |
| `add_time_server(server, fields=None)` | Add an NTP time server. |
| `delete_time_server(server, confirm=False)` | Delete an NTP time server. Requires confirm=True. |
| `start_ntpd()` | Start the NTP (ntpd) service. |
| `stop_ntpd(confirm=False)` | Stop the NTP (ntpd) service. Requires confirm=True. |
| `restart_ntpd(confirm=False)` | Restart the NTP (ntpd) service. Requires confirm=True. |

## IPsec (11)

**Endpoints:** `/vpn/ipsec/phase1(s)`, `/phase2(s)`, `/vpn/ipsec/apply`, `/status/ipsec/sas`

| Tool | Description |
|---|---|
| `list_ipsec_phase1()` | List all IPsec phase 1 (IKE) entries. |
| `create_ipsec_phase1(iketype, interface, remote_gateway, authentication_method, fields=None)` | Create an IPsec phase 1 (IKE) entry. |
| `update_ipsec_phase1(phase1_id, fields=None)` | Update an IPsec phase 1 entry. Only provided fields change. |
| `delete_ipsec_phase1(phase1_id, confirm=False)` | Delete an IPsec phase 1 entry. Requires confirm=True. |
| `add_ipsec_phase1_encryption(phase1_id, encryption_algorithm, hash_algorithm, dhgroup, fields=None)` | Add an encryption entry to an IPsec phase 1 entry. |
| `list_ipsec_phase2()` | List all IPsec phase 2 (child SA) entries. |
| `create_ipsec_phase2(ikeid, mode, fields=None)` | Create an IPsec phase 2 (child SA) entry. |
| `update_ipsec_phase2(phase2_id, fields=None)` | Update an IPsec phase 2 entry. Only provided fields change. |
| `delete_ipsec_phase2(phase2_id, confirm=False)` | Delete an IPsec phase 2 entry. Requires confirm=True. |
| `apply_ipsec_changes()` | Apply pending IPsec configuration changes to the running daemon. |
| `get_ipsec_status()` | Get the current IPsec status (active tunnels, SAs). |

## OpenVPN (13)

**Endpoints:** `/vpn/openvpn/server(s)`, `/client(s)`, `/cso(s)`, `/status/openvpn/servers`, `/status/openvpn/clients`

| Tool | Description |
|---|---|
| `list_openvpn_servers()` | List all OpenVPN server instances. |
| `create_openvpn_server(mode, protocol, device_mode, interface, fields=None)` | Create an OpenVPN server instance. |
| `update_openvpn_server(server_id, fields=None)` | Update an OpenVPN server instance. Only provided fields change. |
| `delete_openvpn_server(server_id, confirm=False)` | Delete an OpenVPN server instance. Requires confirm=True. |
| `list_openvpn_clients()` | List all OpenVPN client instances. |
| `create_openvpn_client(protocol, device_mode, server_addr, server_port, fields=None)` | Create an OpenVPN client instance. |
| `update_openvpn_client(client_id, fields=None)` | Update an OpenVPN client instance. Only provided fields change. |
| `delete_openvpn_client(client_id, confirm=False)` | Delete an OpenVPN client instance. Requires confirm=True. |
| `list_openvpn_csc()` | List all OpenVPN client-specific overrides (CSC). |
| `create_openvpn_csc(common_name, fields=None)` | Create an OpenVPN client-specific override (CSC). |
| `update_openvpn_csc(csc_id, fields=None)` | Update an OpenVPN client-specific override. Only provided fields change. |
| `delete_openvpn_csc(csc_id, confirm=False)` | Delete an OpenVPN client-specific override. Requires confirm=True. |
| `get_openvpn_status()` | Get the current OpenVPN status (connected clients, traffic). |

## Status (7)

**Endpoints:** `/status/carp`, `/diagnostics/config_history/revisions`, `/status/logs/{dhcp,firewall,system}`, `/status/logs/settings`

| Tool | Description |
|---|---|
| `get_carp_status()` | Get the current CARP status. |
| `update_carp_status(fields=None)` | Update CARP status. |
| `get_config_history()` | Get the configuration history log. |
| `get_dhcp_log()` | Get the DHCP log. |
| `get_firewall_log()` | Get the firewall log. |
| `get_system_log()` | Get the system log. |
| `update_log_settings(fields=None)` | Update log settings. |
