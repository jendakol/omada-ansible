# Omada Ansible Test Suite

Comprehensive test suite for validating Omada SDN Ansible playbooks against a production controller using an isolated test site.

## Quick Start

Offline checks (no controller needed, only Docker) - run before every commit:

```bash
make -C tests check   # or ./tests/check.sh
```

Runs `ansible-playbook --syntax-check` for `playbooks/site.yml` and every `tests/playbooks/*.yml`, then the `service/` pytest suite. Takes about a minute. The pytest suite includes `service/tests/test_client.py` (retries, error mapping, paging and login with a stubbed session; no network) and `service/tests/test_config.py` (config file loading and validation).

```bash
# Setup isolated test site
./tests/setup-test-site.sh

# Run all tests (sequential order)
./tests/run-all-tests.sh

# Run tests in random order (validates independence)
./tests/run-all-tests.sh --random

# Cleanup test site
./tests/cleanup-test-site.sh
```

## End-to-end tests of omada-api

```bash
make -C tests e2e           # or ./tests/e2e.sh
./tests/e2e.sh --ansible    # plus all playbook tests against the same controller
./tests/e2e.sh --vault      # against your own controller instead
```

Needs only Docker. By default a throwaway controller (`mbentley/omada-controller`, override with `OMADA_E2E_IMAGE`)
is started on its own network with no published ports, set up through the first-run wizard API, and removed at the
end. It needs about 2 GB of free memory and 1-2 minutes to start. Running it means you accept TP-Link's Terms of Use.

`--vault` uses the credentials in `inventories/test/group_vars/all/vault.yml` (or `OMADA_E2E_VAULT`; encrypted files
need `ANSIBLE_VAULT_PASSWORD_FILE`). It deletes and recreates the site `Test-Automation` and touches no other site.
The controller needs a valid TLS certificate.

What is checked: for each resource type (`e2e/resources.py`) create, update, delete, no-op second plan, stale plan
(409), drift repair, discard and git commit; an object created directly on the controller shows as a delete and is
removed; a field changed directly on the controller shows as an update and is restored; token scopes, guards, MCP;
DHCP IP changes and two devices swapping IPs; IP groups: members from the device registry (order, a device IP
change updates every group listing it), validation, an IPv4 -> IPv6 switch, the same name as IP and IP-Port group
(each type is a resource of its own in `e2e/resources.py`); firewall rules (named `<acl_type>/<name>` in the
scenarios): order (new rules at each position form, a move, order drift and a rule created behind the service
between managed ones), a rule using a group created by the same apply, the same name in two ACL types, validation
(no position, `bidirectional`, MAC type, unknown group or VLAN, gateway LAN-to-LAN with groups, deleting a used
group), and the automatic rollback after a write the controller refuses (the same network on both sides of a
gateway LAN-to-LAN rule, -33750); a manual rollback to the committed state (drift repaired, working copy and commits
untouched; other automatic rollback cases, e.g. a failed reorder, are covered by the unit tests); and parity with the
Ansible roles `port_forward`, `dhcp_reservations`, `ip_groups` and `firewall_policies` (`changed=0` after a service
apply, including the ACL order and forced group kinds, and the service has nothing to do after Ansible repairs drift:
a deleted rule, a changed rule and a reversed order). Results are read from the controller by a client independent
of `omada_core`.

The test inventory's networks are created by the `vlans` role before the service tests, so the service finds them in
sync. The `vlans` scenarios create, update (subnet; no param-check, the controller refuses it for an existing VLAN id), delete and repair VLANs (the primary network is not
touched); parity also covers the `vlans` role. The branch of a site with a gateway (`deviceMac` in the update
payload) is not testable here.

The PPSK profile of the test inventory (`wireless_ppsk.yml`, copied into the e2e repo) is created by the
`ppsk_profiles` role together with the networks (`--tags vlans,ppsk`) and is the baseline of the `ppsk_profiles`
resource (lifecycle scenarios as for the other lists; the entries are read back in detail by `omada.py`).
`test_ppsk_passwords_are_compared_but_never_shown` changes only a password behind the service and checks that the
plan shows an update without the password. Parity creates a profile whose entries name a VLAN of the same apply,
requires the role to report `changed=0` for it (the role's compare against the real detail response), and lets
Ansible restore a drifted password.

The SSIDs of the test inventory (`wireless_ssids.yml`: one with a password and VLAN, one with the PPSK profile above)
are created by the `wifi` role (`--tags vlans,ppsk,wifi`; SSIDs work on the gateway-less test site) and are the
baseline of the `wifi_ssids` resource (lifecycle scenarios as for the other lists; `omada.py` reads the SSID
list, passphrase included). `test_ssid_passphrase_is_compared_but_never_shown` changes only the passphrase behind
the service, `test_ssid_of_a_ppsk_profile` creates a PPSK SSID with its profile in one apply and deletes both in
the safe order. Parity creates an SSID on a VLAN of the same apply and a PPSK SSID on a profile of the same apply,
requires the `wifi` role to report `changed=0` for them (its compare against the real list items), and lets
Ansible restore a drifted SSID and recreate a deleted one.

The mDNS rule of the test inventory (`services_multicast.yml`, copied into the e2e repo) is created by the baseline
sync (the controller accepts mDNS rules on the gateway-less test site). `test_mdns_forwarding_singleton` (not in
`e2e/resources.py`, whose entries are lists) checks the resolved network ids, an update, drift repair, that
`enabled: false` and a reset leave the controller's rule alone, and the refusal of an unknown VLAN. Parity adds a
client network that the same apply creates (`parity-lab`) and, after drift, lets Ansible (`--tags multicast`) restore
the rule.

Not covered: there is no gateway device, so actual traffic forwarding and WAN selection are not tested.

Known gaps:

- The personal-data scan in `tests/check.sh` (`tests/scan-personal-data.sh`) checks generic patterns only unless
  the untracked `tests/.personal-patterns` (one regex per line: own domain, names, ...) exists; without it the
  own-strings part is a no-op.
- The service refuses unknown keys in the YAML (edits and plan), the Ansible roles ignore them; parity tests use
  inventories without unknown keys.
- The throwaway controller has no devices or connected clients, so the `/live` endpoints are only checked to answer
  (clients known from earlier DHCP reservations show as offline, never seen); how devices, clients and the inventory
  are joined is covered by the unit tests.
- Switch ports (`switch_ports`) have no entry in `e2e/resources.py`: the throwaway controller has no switch and
  none can be faked. e2e only plans an entry for a switch the controller does not know (a violation, nothing
  written). The unit tests cover the rest on made-up responses shaped like those of an ES208GP:
  `test_switch_ports.py` (mapping, guards, rollback, REST and MCP), `test_switch_ports_http.py` (URLs, error codes,
  verification and restore). No automated test writes a port of a real switch; the manual check below does.
- Changing `binding_type` of an existing switch rule is not refused on edit: the controller refuses it at apply
  (-33616) and the automatic rollback restores the rule (needs no switch; not in e2e).

## Manual check of a switch port write

```bash
./tests/switch-port-smoke.sh --site <site> --switch <name on the controller> --port <free port> --plan-only
./tests/switch-port-smoke.sh --site <site> --switch <name on the controller> --port <free port>
```

Run it by hand after a change of `switch_ports.py` or a controller upgrade; nothing else runs it. Unlike all other
tests it works on a **real switch**, in whatever site that switch is in. It starts a local omada-api (host network,
port `OMADA_E2E_PORT`) over a throwaway inventory holding only that switch, renames the port, reads it back and
restores the label, also after a failure or Ctrl-C. Before each apply it requires the plan to be that one label
change. It refuses a port with a link, a protected port and a port without a label. Credentials come from `vault.yml`
as for `e2e.sh --vault` (`OMADA_E2E_VAULT`); `--insecure` accepts a self-signed certificate, `--yes` skips the
question before writing. If the restore fails, it prints the label to set by hand. Use a controller account of its
own: a second login may end other sessions of the same account.

It shows that the controller accepts the write of a whole port and keeps its other settings, not that VLAN or PoE
changes take effect.

## Test Coverage

All tests validate the complete lifecycle: **CREATE** → **UPDATE** → **IDEMPOTENCY**

| Test | Feature | What It Tests |
|------|---------|---------------|
| **controller_auth** | Authentication | Controller login and site selection |
| **infra_networks** | VLANs & DHCP | Network creation, DHCP auto-generation from devices |
| **wireless_ssids** | WiFi SSIDs | SSID creation, security settings, renaming |
| **wireless_ppsk** | PPSK | PPSK profiles and their keys |
| **security_ip_groups** | IP Groups | Create/update, no writes on re-run, drift repair of each compared field (IP, mask, entry description, order, extra entry, ports, port order), same name as IP and IP-Port group, IPv6 group, refusals before any write |
| **security_firewall** | Firewall Rules | Gateway, switch and EAP rules: create, update, ordering, no writes on re-run, drift repair of each compared field (incl. omitted `stateMode`/direction keys), reorder around an unmanaged rule created via the API, same rule name in several ACL types, group name collisions, refusals (`bidirectional: true`, MAC type, ambiguous group, duplicate) |
| **services_multicast** | mDNS Forwarding | Multicast service discovery across VLANs |
| **nat_port_forward** | Port Forwarding | NAT port forwarding, port changes |
| **infra_dhcp_reservations** | DHCP Reservations | Manual reservations, IP/name/enabled updates, cleanup |
| **services_wireguard** | WireGuard VPN | Servers and peers (works without a gateway), updates, cleanup |
| **cleanup** | Auto-cleanup | Deletion of objects removed from config for every resource type, incl. referenced objects removed together with their referrers (VLAN, PPSK profile, IP groups) |

## Running Tests

### Sequential Order

Run tests one after another in a fixed order:

```bash
./tests/run-all-tests.sh
```

### Random Order

Run tests in random order to validate independence:

```bash
# Random order, single run
./tests/run-all-tests.sh --random

# Random order, 3 iterations (thorough validation)
./tests/run-all-tests.sh --random --iterations 3
```

### Individual Test

Run a specific test:

```bash
# Setup fresh environment
echo "yes" | ./tests/cleanup-test-site.sh
./tests/setup-test-site.sh

# Run specific test
./tests/run-test.sh security_firewall
```

### Script Options

```bash
./tests/run-all-tests.sh --help

Options:
  -r, --random              Run tests in random order
  -i, --iterations N        Run tests N times (default: 1)
  -v, --verbose            Show test output during execution
  -h, --help               Show help message
```

## Test Architecture

### Isolated Test Site

Tests run against a dedicated "Test-Automation" site on your production controller:

- **Production site**: Remains completely untouched
- **Test site**: Isolated environment for all test operations
- **Automatic cleanup**: Test data removed when desired
- **Safe execution**: Zero risk to production

### Test Phases

Each test verifies the complete resource lifecycle:

1. **CREATE Phase**
   - Sets up infrastructure (VLANs if needed)
   - Creates resources with initial configuration
   - Verifies resources were created correctly

2. **UPDATE Phase**
   - Modifies existing configuration
   - Re-runs role with updated config
   - Verifies changes were applied

Idempotence of `ip_groups` and `firewall_policies` is checked by write count, not by comparing objects: both roles
append every POST/PUT/PATCH/modifyIndex/DELETE to the fact `omada_writes`; the tests reset it, re-run the role and
assert it is empty (`99_test_full_integration.yml` does the same after a full run).

3. **ORDERING Phase** (firewall only)
   - Creates multiple rules in specific order
   - Verifies rules receive correct index values (1, 2, 3...)
   - Confirms rule ordering via modifyIndex API

4. **IDEMPOTENCY Phase**
   - Re-runs role with same config
   - Verifies no unnecessary changes made
   - Confirms true idempotent behavior

The per-test phases only assert that controller state did not change. For a stricter check run
`make idempotence` (`./idempotence.sh`): setup site, full integration twice, and the second
`PLAY RECAP` must show `changed=0` (any write counts, e.g. an unconditional PUT). Failing tasks are listed
by name; logs go to `/tmp/omada-idempotence.*` (may contain request data). The site is cleaned up afterwards
(`--keep-site` to keep it).

There is no known exception: the controller returns the SSID passphrase and the PPSK passwords in clear text, so
`wifi` compares the SSID list item and PATCHes only on a difference (`omada_matches` over the fields the role sends,
passphrase included), and `ppsk_profiles` compares the profile detail (entry name, password, VLAN) and writes only on a
difference.

### Independence

All tests are fully standalone:
- Each test includes its own dependencies
- Tests can run in any order
- No hidden dependencies between tests
- **Validated**: 21/21 test executions passed in random order (3 iterations)

## Test Execution Times

- Individual test: 1.5-7 minutes (firewall test is longest)
- Full suite (sequential): 20-30 minutes
- Full suite (3 random iterations): 60-90 minutes

## Site Management

### Setup Test Site

```bash
./tests/setup-test-site.sh
```

Creates the "Test-Automation" site on your controller. Reuses existing site if present.

### Cleanup Test Site

```bash
./tests/cleanup-test-site.sh
```

⚠️ **Warning**: This deletes the Test-Automation site and all its data (VLANs, DHCP, WiFi, firewall rules, etc.). You will be prompted for confirmation.

## Test Configuration

Tests connect to your controller but use a separate isolated site:

```yaml
# Location: tests/inventories/test/group_vars/all/00_controller.yml
omada_controller_url: "{{ vault_omada_controller_url }}"  # see vault.yml.example
omada_site: "Test-Automation"  # Isolated test site
omada_username: "{{ vault_omada_username }}"
omada_password: "{{ vault_omada_password }}"
```

All test data uses "Test-" prefix for easy identification:
- VLANs: Test-Trusted (10), Test-IoT (20)
- Devices: test-device-1, test-device-2
- SSIDs: Test-SSID
- Groups: Test-Group-1
- Rules: Test-Allow-Rule, Test-Port-Forward

## Requirements

- Docker (for running Ansible in container)
- Network access to Omada Controller
- Test credentials configured (see below)
- Omada Controller with admin access

### Setting Up Test Credentials

The tests run against your own controller, in an isolated `Test-Automation` site.

```bash
cd tests/inventories/test/group_vars/all
cp vault.yml.example vault.yml   # gitignored
chmod 600 vault.yml
# edit vault.yml: controller URL, admin username and password
```

Encryption is optional. To encrypt the file, store a vault password in
`~/.ansible/vault_pass` and run `ansible-vault encrypt vault.yml`; the test
scripts pick the password file up automatically.

## Troubleshooting

### Tests Fail with "Site Not Found"

Create the test site:

```bash
./tests/setup-test-site.sh
```

### Tests Fail with "Authentication Failed"

1. Verify credentials in `tests/inventories/test/group_vars/all/00_controller.yml`
2. Check controller URL in test configuration
3. If using vault, ensure vault password file exists at `~/.ansible/vault_pass`
4. Ensure controller is accessible from your network

### Clean Slate Testing

Start completely fresh:

```bash
# Delete test site and all data
./tests/cleanup-test-site.sh

# Recreate clean test site
./tests/setup-test-site.sh

# Run tests
./tests/run-all-tests.sh
```

---

**Status**: ✅ All 7 tests passing
**Last Updated**: 2026-01-05
