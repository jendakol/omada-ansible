# Omada SDN API Reference

This file contains anonymized API request/response examples for reference.

Secrets are returned by the controller (6.3) in clear text: SSID `pskSetting.securityKey`, PPSK `ppsk[].psk`
(profile detail only), WireGuard `privateKey` and peer `presharedKey`. omada-api masks them in every output.

## Authentication

### Get Controller Info
```
GET /api/info
Response: {
  "result": {
    "omadacId": "<controller-id>",
    "controllerVer": "6.0.0.25"
  }
}
```

### Login
```
POST /{omadacId}/api/v2/login
Body: {
  "username": "admin",
  "password": "password"
}

Response Cookies:
- TPOMADA_SESSIONID: <session-id>
- csrfToken: <csrf-token>

Response Body: {
  "result": {
    "token": "<auth-token>"
  }
}
```

Subsequent requests send the token as `Csrf-Token: <auth-token>` header together with the
`TPOMADA_SESSIONID` cookie (a cookie-keeping HTTP session is enough).

### Logout
```
POST /{omadacId}/api/v2/logout
Response: {"errorCode": 0, "msg": "Success."}
```

### Login on 6.3 (web UI)

The 6.3 web UI logs in **without** the `{omadacId}` prefix (the prefixed call above still works):
```
POST /api/v2/login                                    {"username": "admin", "password": "password"}
GET  /api/v2/current/login-status?needToken=true      -> result.csrfToken
POST /{omadacId}/api/v2/logout
```

## First-run setup (fresh controller)

Only used by the E2E tests. `GET /api/info` returns `errorCode: -1611` while starting and `configured: false` until
the wizard is finished.

```
POST /{omadacId}/api/v2/anon/local/register
{"username": "admin-user", "password": "<password>"}

POST /{omadacId}/api/v2/login          (same body; the next call uses its token)

POST /{omadacId}/api/v2/anon/cmd/wizardConfigForLocal
{"orgName": "Omada Network", "region": "Czechia", "timeZone": "UTC", "language": 1, "expImprove": false,
 "networkConfig": {"enable": true, "name": "network", "devices": []}}
```

The wizard response contains the generated device account password.

## Networks (VLANs)

### List Networks
```
GET /api/v2/sites/{siteId}/setting/lan/networks?currentPage=1&currentPageSize=50
```

Response items (anonymized, trimmed): `id`, `name` (the primary network is `"LAN(Default)"`), `vlan`, `primary`,
`gatewaySubnet` (`"10.77.7.1/24"`), `dhcpSettings` (`enable`, `ipRangePool` as strings and/or `ipRangeStart` /
`ipRangeEnd` as integers, `leasetime`, `dhcpns`, `priDns`, `sndDns`), `igmpSnoopEnable`, `isolation`, and for the
update payload `interfaceIds`, `deviceMac` (only with a gateway), `application`, `fastLeaveEnable`,
`existMultiVlan`, `totalIpNum`, `dhcpServerNum`, `listIndex`.

Delete: `DELETE /api/v2/sites/{siteId}/setting/lan/networks/{networkId}` (VLAN 1 / the primary network is never
deleted by the role or omada-api).

How the role and omada-api compare: only name (without `(Default)`), `gatewaySubnet`, DHCP enable / range / lease time /
DNS mode and servers, `igmpSnoopEnable`, `isolation`. Update body (`PUT .../networks/{networkId}/confirm`):
`{"deviceConfig": {"portIsolationEnable": false, "flowControlEnable": false, "deviceList": [], "internetPorts":
<interfaceIds>, "tagIds": [], "gateway": <deviceMac, only if present>}, "lanNetwork": {<body below>, "id":
"<network-id>", "application": 0, "fastLeaveEnable": false, "existMultiVlan": false, "totalIpNum": 254,
"dhcpServerNum": 0, "listIndex": 1, "deviceMac": <only if present>}}`. Create body (`POST .../networks/confirm`):
`{"deviceConfig": {"portIsolationEnable": false, "flowControlEnable": false, "deviceList": [], "tagIds": []},
"lanNetwork": {<body below>}}`. A failed `param-check` answers `errorCode` != 0 (HTTP 400); omada-api stops there.

### OpenAPI v1 with the web session
VLAN create/update goes through the OpenAPI base, but works with the `/api/v2` login session (cookie
`TPOMADA_SESSIONID` + `Csrf-Token` header) if the header `omada-request-source: web-local` is added.
```
POST /openapi/v1/{omadacId}/sites/{siteId}/networks/param-check
POST /openapi/v1/{omadacId}/sites/{siteId}/networks/confirm
PUT  /openapi/v1/{omadacId}/sites/{siteId}/networks/{networkId}/confirm
Headers: Csrf-Token: <token>, Cookie: TPOMADA_SESSIONID=<session>, omada-request-source: web-local

Body: {
  "name": "Example", "deviceType": 1, "vlanType": 0, "vlan": 777, "gatewaySubnet": "10.77.7.1/24",
  "dhcpSettings": {"enable": true, "ipRangePool": [{"ipaddrStart": "10.77.7.1", "ipaddrEnd": "10.77.7.254"}],
                   "leasetime": 120, "gatewayMode": "auto", "options": [], "dhcpns": "auto"},
  "upnpLanEnable": false, "igmpSnoopEnable": true, "dhcpGuard": {"enable": false},
  "dhcpv6Guard": {"enable": false}, "isolation": false
}
Response (param-check): {"errorCode": 0, "msg": "Success."}
```
| Cookie | Csrf-Token | `omada-request-source` | Result |
|---|---|---|---|
| yes | yes | no | HTTP 401, `-44116 Open API Authorized failed, please check whether the input parameters are legal.` |
| yes | yes | yes | HTTP 200, `errorCode 0` |
| yes | no | yes | HTTP 200, `-1200` (logged out) |
| no | yes | yes | HTTP 200, `-1200` (logged out) |

The `-44116` error looks like an auth failure but only means the header is missing. There is no list endpoint
under OpenAPI (`GET .../networks` and `.../lan/networks` return HTTP 404): read networks via `/api/v2`.

## WAN

### Get WAN Networks
```
GET /api/v2/sites/{siteId}/setting/wan/networks

Response: {
  "result": {
    "portUuids": ["1_<uuid>", "2_<uuid>"],      # active WAN ports
    "wanPortSettings": [
      {"portName": "WAN2", "portUuid": "2_<uuid>", ...}
    ]
  }
}
```

## NAT Port Forwarding

List endpoints are paginated: `result.totalRows`, `result.currentPage`, `result.data`.

### List Port Forwarding Rules
```
GET /api/v2/sites/{siteId}/setting/transmission/portForwardings?currentPage=1&currentPageSize=100

Response: {
  "result": {
    "totalRows": 1, "currentPage": 1, "currentSize": 100,
    "data": [{
      "id": "<rule-id>",
      "site": "<site-id>",
      "name": "web-https",
      "status": true,                 # enabled
      "from": 0,
      "interfaceWanPortId": ["2_<uuid>"],
      "virtualWanId": [],
      "externalPort": "443",          # string, may be a range "8000-8010"
      "forwardIp": "192.0.2.10",
      "forwardPort": "443",
      "protocol": 1,                  # 0=TCP+UDP, 1=TCP, 2=UDP
      "dMZ": false,
      "resource": 0,                  # read-only fields below
      "existWanIp": false,
      "existVirtualWan": false,
      "featureDescription": [...]
    }],
    "supportWanIp": ..., "supportVirtualWan": ..., "supportByDsLiteAndMapE": ...
  }
}
```

### Create / Update / Delete Port Forwarding Rule
```
POST   /api/v2/sites/{siteId}/setting/transmission/portForwardings
PUT    /api/v2/sites/{siteId}/setting/transmission/portForwardings/{ruleId}
DELETE /api/v2/sites/{siteId}/setting/transmission/portForwardings/{ruleId}

Body (POST/PUT): {
  "name": "web-https", "status": true, "externalPort": "443", "forwardIp": "192.0.2.10",
  "forwardPort": "443", "protocol": 1, "dMZ": false, "from": 0,
  "interfaceWanPortId": ["2_<uuid>"], "virtualWanId": []
}
```

## WiFi (WLAN)

### List WLANs
```
GET /api/v2/sites/{siteId}/setting/wlans?currentPage=1&currentPageSize=50
```

### List SSIDs
```
GET /api/v2/sites/{siteId}/setting/wlans/{wlanId}/ssids?currentPage=1&currentPageSize=50

Response item (excerpt): {
  "pskSetting": {"securityKey": "<clear text>", "encryptionPsk": 3, "versionPsk": 4, "gikRekeyPskEnable": false}
}
```

### Update SSID with VLAN
```
PATCH /api/v2/sites/{siteId}/setting/wlans/{wlanId}/ssids/{ssidId}

Body: {
  "name": "Home",
  "vlanSetting": {
    "mode": 1,
    "customConfig": {
      "customMode": 0,
      "lanNetworkVlanIds": {
        "<network-id>": [30]
      }
    }
  }
}
```

### Update SSID with PPSK
```
PATCH /api/v2/sites/{siteId}/setting/wlans/{wlanId}/ssids/{ssidId}

Body: {
  "name": "MyNetwork",
  "band": 3,  # 1=2.4GHz, 2=5GHz, 3=2.4+5GHz, 7=2.4+5+6GHz (PPSK doesn't support 6GHz)
  "guestNetEnable": true,
  "security": 4,  # 4 = PPSK (WPA2/WPA3-Personal with multiple passwords)
  "broadcast": true,
  "vlanSetting": {
    "mode": 0  # Fixed VLAN not used with PPSK
  },
  "pskSetting": {
    "encryptionPsk": 3,  # AES
    "versionPsk": 2,  # WPA2
    "gikRekeyPskEnable": false
    # No securityKey - passwords come from PPSK profile
  },
  "ppskSetting": {
    "ppskProfileId": "<ppsk-profile-id>",
    "macFormat": 2,
    "type": 0
  },
  "pmfMode": 3,  # Protected Management Frames (required for PPSK)
  "rateLimit": {
    "downLimitEnable": false,
    "upLimitEnable": false
  },
  "ssidRateLimit": {
    "downLimitEnable": false,
    "upLimitEnable": false
  },
  "wlanScheduleEnable": false,
  "rateAndBeaconCtrl": {
    "rate2gCtrlEnable": false,
    "rate5gCtrlEnable": false,
    "rate6gCtrlEnable": false
  },
  "macFilterEnable": false,
  "wlanId": "",
  "enable11r": false,
  "multiCastSetting": {
    "multiCastEnable": true,
    "arpCastEnable": true,
    "filterEnable": false,
    "ipv6CastEnable": true,
    "channelUtil": 100
  },
  "greEnable": false,
  "prohibitWifiShare": false,
  "mloEnable": false
}
```

### Create / Delete SSID
```
POST   /api/v2/sites/{siteId}/setting/wlans/{wlanId}/ssids            (body as in the PATCH examples above)
DELETE /api/v2/sites/{siteId}/setting/wlans/{wlanId}/ssids/{ssidId}
```
`GET .../ssids/{ssidId}` does not exist on controller 6.3 (`errorCode -1600: Unsupported request path`). The items of
the list (`GET .../ssids`) carry the SSID body, `pskSetting.securityKey` and
`vlanSetting.customConfig.lanNetworkVlanIds` included. The `wifi` role and omada-api compare the list item of every
SSID of the inventory (first WLAN group only) with the keys they send (loosely typed; `wlanId` is sent empty and left
out; the network -> VLAN map as a whole), passphrase included, before writing. That the list item echoes `band`,
`pmfMode`, `guestNetEnable` etc. unchanged is an assumption confirmed only by the e2e suite. The role always sends band 3 / security 4 / pmfMode 3 for PPSK, else 7 / 3 / 2.

## PPSK (Private Pre-Shared Key) Profiles

### List PPSK Profiles
```
GET /api/v2/sites/{siteId}/setting/profiles/ppsk?type=0

Response: {
  "errorCode": 0,
  "msg": "Success.",
  "result": [
    {
      "id": "<ppsk-profile-id>",
      "profileName": "Home-PPSK",
      "ssid": ["MyNetwork"],  # SSIDs using this profile
      "type": 0,
      "resource": 0
    }
  ]
}
```
The list carries no `ppsk` entries (keys: `id, profileName, ssid, type, resource, rateLimit, expiration`).
The passwords come only from the detail, in clear text:
```
GET /api/v2/sites/{siteId}/setting/profiles/ppsk/{profileId}

Response (excerpt): {"result": {"profileName": "Home-PPSK", "ppsk": [{"name": "k1", "psk": "<clear text>", "vlan": 10, ...}]}}
```
The `ppsk_profiles` role and omada-api read this detail for every profile of the inventory and compare entry name,
`psk` and `vlan` (no VLAN = missing or 0, an assumption confirmed only by the e2e suite) before writing.

### Create PPSK Profile
```
POST /api/v2/sites/{siteId}/setting/profiles/ppsk

Body: {
  "profileName": "Home-PPSK",
  "ppsk": [
    {
      "name": "Trusted-Devices",
      "psk": "TrustedPass123!",
      "mac": "",  # Usually empty, can restrict to specific MAC
      "vlan": 10  # VLAN ID (integer) - devices using this password go to this VLAN
    },
    {
      "name": "IoT-Devices",
      "psk": "IoTPass123!",
      "mac": "",
      "vlan": 20
    },
    {
      "name": "Guest-Access",
      "psk": "GuestPass123!",
      "mac": ""
      # No vlan - uses SSID default VLAN
    }
  ],
  "type": 0
}

Response: {
  "errorCode": 0,
  "msg": "Success.",
  "result": {
    "id": "<ppsk-profile-id>",
    "profileName": "Home-PPSK",
    ...
  }
}
```

### Update PPSK Profile
```
POST /api/v2/sites/{siteId}/setting/profiles/ppsk/{ppskProfileId}

Body: {
  "profileName": "Home-PPSK",
  "ppsk": [
    {
      "name": "Trusted-Devices",
      "psk": "TrustedPass123!",
      "mac": "",
      "vlan": 10
    },
    {
      "name": "IoT-Devices",
      "psk": "IoTPass123!",
      "mac": "",
      "vlan": 20
    }
  ],
  "type": 0,
  "resource": 0  # Required for updates
}
```

### Delete PPSK Profile
```
DELETE /api/v2/sites/{siteId}/setting/profiles/ppsk/{ppskProfileId}
```

**Notes:**
- PPSK allows one SSID with multiple passwords, each assigning to a different VLAN
- `security: 4` indicates PPSK mode on the SSID
- PPSK only supports 2.4GHz and 5GHz (not 6GHz)
- `pmfMode: 3` (Protected Management Frames) is required for PPSK
- `mac` field usually empty - used to restrict specific MAC addresses to certain passwords
- `vlan` field is integer VLAN ID - if omitted, uses SSID's default VLAN
- Password requirements: minimum 8 characters, WPA2/WPA3 standards
- Each entry in `ppsk` array represents a different password with its own VLAN assignment

## IP Groups

### List IP Groups by type
```
GET /api/v2/sites/{siteId}/setting/profiles/groups/0?currentPage=1&currentPageSize=100   # type 0 only (+ IPGroup_Any)
GET /api/v2/sites/{siteId}/setting/profiles/groups/1?currentPage=1&currentPageSize=100   # IP-port groups only
GET /api/v2/sites/{siteId}/setting/profiles/groups/3?currentPage=1&currentPageSize=100   # IPv6 (+ IPv6Group_Any)
# Note: /setting/profiles/groups?type=N ignores `type` and returns every group of every type,
# including the built-ins DomainGroup_Any (type 7) and IPv6Group_Any.

Response (type 0):
{
  "errorCode": 0, "msg": "Success.",
  "result": {"data": [
    {"groupId": "000000000000000000000010", "site": "000000000000000000000001", "name": "IPGroup_Any",
     "type": 0, "resource": 0, "count": 1, "ipList": [{"ip": "0.0.0.0", "mask": 0}]},
    {"groupId": "000000000000000000000011", "site": "000000000000000000000001", "name": "Example-Group",
     "type": 0, "resource": 0, "count": 2,
     "ipList": [{"ip": "192.0.2.10", "mask": 32, "description": "Device: example"},
                {"ip": "198.51.100.0", "mask": 24, "description": ""}]}
  ]}
}
```

**Notes (controller 6.3.0.111):**
- There is no GET for a single group (`-1600 Unsupported request path`).
- `description` (group level) is accepted on POST/PATCH but never returned.
- `mask`/`prefix` sent as strings come back as ints. Ports sent as ints come back as strings.
- List order is preserved as sent. Host bits are not normalized (`192.0.2.5/24` is stored as is). Duplicates are kept.
- `count` is computed by the controller (the value sent is ignored). `key` in `ipList` items is optional on PATCH and never returned.
- Null fields (`ipv6List`, `portList`, ...) are omitted from GET: null is the same as missing.
- Empty `ipList` (type 0) → `-1001 The ipList of group should not be empty.`
- Empty `portList` (type 1) → `-1001 The port list of IPPortGroup should not be empty.`
- Names are 1-64 characters and unique per type (`-33702 This group name already exists.`). The same name in type 0 and type 1 is allowed.
- `IPGroup_Any` is a normal type-0 group with a per-site ObjectId and no `buildIn` flag (find it by name and type).
  PATCH/DELETE → `-33729 Default IpGroup not allowed to be edited.` `IPv6Group_Any` (`"BI-IPv6Group_Any"`) and
  `DomainGroup_Any` have fixed ids and `buildIn: true`.
- Deleting a group used by an ACL → `-33717` (IP group) / `-33718` (IP-Port group).
- POST returns the new `groupId` as `result`.
- The list result has only `data` (no `totalRows`): request one page large enough. The role and omada-api use
  `currentPageSize=1000`.
- Delete: `DELETE /api/v2/sites/{siteId}/setting/profiles/groups/{type}/{groupId}`.
- The role and omada-api key groups by (type, name), send the full body on create and PATCH (PATCH adds
  `resource: 0`) and compare it with the list entry strictly, in order, without `description`/`count`/`resource`.
  Only the built-ins (0, `IPGroup_Any`) and (3, `IPv6Group_Any`) are left alone, by exact type and name: a user
  group such as `Lab-Group_Any` is an ordinary group.

### Create IP Group
```
POST /api/v2/sites/{siteId}/setting/profiles/groups

Body (IPv4):
{
  "name": "Group-Name",
  "type": 0,
  "ipList": [
    {"ip": "192.168.1.1", "mask": "32", "description": ""}
  ]
}

Body (IPv6):
{
  "name": "Group-Name",
  "type": 3,
  "ipv6List": [
    {"ip": "2001:db8::1", "prefix": "128", "description": ""}
  ]
}
```

### Update IP Group
```
PATCH /api/v2/sites/{siteId}/setting/profiles/groups/0/{groupId}  # IPv4
PATCH /api/v2/sites/{siteId}/setting/profiles/groups/3/{groupId}  # IPv6
```
PATCH replaces the group: a minimal body `{"name", "type", "ipList"}` works and fully replaces `ipList`.

## IP-Port Groups

IP-Port groups combine IP addresses with port numbers for granular firewall control (type=1).

### List IP-Port Groups
```
GET /api/v2/sites/{siteId}/setting/profiles/groups/1?currentPage=1&currentPageSize=100
```
(`?type=1` is ignored by the controller; see List IP Groups.)

### Get IP-Port Group (Example Response)
```json
{
  "groupId": "000000000000000000000001",
  "site": "000000000000000000000002",
  "name": "dns group",
  "ipList": [
    {
      "ip": "192.168.10.11",
      "mask": 32,
      "description": ""
    }
  ],
  "portType": 0,
  "portList": ["53"],
  "portMaskList": [],
  "count": 2,
  "type": 1,
  "resource": 0
}
```

### Create IP-Port Group (No IPs, Single Port)
```
POST /api/v2/sites/{siteId}/setting/profiles/groups

Body:
{
  "name": "tst",
  "type": 1,
  "ipList": [],
  "ipv6List": null,
  "macAddressList": null,
  "portList": ["53"],
  "countryList": null,
  "description": "",
  "portType": 0,
  "domainNamePort": null,
  "ouiList": null,
  "count": 0
}
```

### Create IP-Port Group (Multiple IPs, Single Port)
```
POST /api/v2/sites/{siteId}/setting/profiles/groups

Body:
{
  "name": "tst2",
  "type": 1,
  "ipList": [
    {
      "ip": "192.168.10.11",
      "mask": "32",
      "key": 1767904271724,
      "description": ""
    },
    {
      "ip": "192.168.20.11",
      "mask": "32",
      "key": 1767904282938,
      "description": ""
    }
  ],
  "ipv6List": null,
  "macAddressList": null,
  "portList": ["53"],
  "countryList": null,
  "description": "",
  "portType": 0,
  "domainNamePort": null,
  "ouiList": null,
  "count": 0
}
```

### Update IP-Port Group
```
PATCH /api/v2/sites/{siteId}/setting/profiles/groups/1/{groupId}

Body:
{
  "name": "tst3",
  "type": 1,
  "resource": 0,
  "ipList": [
    {
      "ip": "192.168.10.11",
      "mask": 32,
      "description": "",
      "key": 1767904811339
    },
    {
      "ip": "192.168.20.11",
      "mask": 32,
      "description": "",
      "key": 1767904811340
    }
  ],
  "ipv6List": null,
  "macAddressList": null,
  "portList": ["53", "54", "55"],
  "countryList": null,
  "portType": 0,
  "domainNamePort": null,
  "ouiList": null,
  "count": 4
}
```

**Notes:**
- `type: 1` indicates IP-Port group (vs type: 0 for IP-only group)
- `portType: 0` indicates TCP/UDP ports
- `count` in listing = number of IP ranges + number of ports (computed; the value sent is ignored)
- `key` in `ipList` items (timestamp-based, sent by the web UI) is optional and never returned
- `portList` keeps its order; ranges stay `"a-b"`; `"0"` and `"1-65535"` are accepted; `ipList` may be `[]`

## Firewall ACLs

### List ACLs
```
GET /api/v2/sites/{siteId}/setting/firewall/acls?currentPage=1&currentPageSize=50&type=0  # Gateway
GET /api/v2/sites/{siteId}/setting/firewall/acls?currentPage=1&currentPageSize=50&type=1  # Switch
GET /api/v2/sites/{siteId}/setting/firewall/acls?currentPage=1&currentPageSize=50&type=2  # EAP
```

### Create ACL (Basic - Network to Network)
```
POST /api/v2/sites/{siteId}/setting/firewall/acls?type=0

Body: {
  "name": "Rule-Name",
  "type": "0",
  "policy": "1",  # 0=deny, 1=allow
  "protocols": [256],  # 256=all
  "sourceType": "0",  # 0=network
  "sourceIds": ["<network-id>"],
  "destinationType": "0",
  "destinationIds": ["<network-id>"],
  "status": true,
  "direction": {
    "lanToLan": true,
    "lanToWan": false
  }
}
```

### Create Gateway ACL with IP-Port Group (LAN/WAN)
```
POST /api/v2/sites/{siteId}/setting/firewall/acls

Body: {
  "name": "tst-gw",
  "status": true,
  "policy": 0,  # 0=deny, 1=allow
  "protocols": [256],  # 256=all protocols
  "sourceType": 0,  # 0=network
  "sourceIds": ["000000000000000000000003"],  # Network ID
  "destinationType": 2,  # 2=IP-Port group
  "destinationIds": ["000000000000000000000004"],  # IP-Port group ID
  "direction": {
    "wanInIds": [],
    "vpnInIds": [],
    "lanToWan": true,
    "lanToLan": false
  },
  "type": 0,  # 0=Gateway ACL
  "ipSec": 0,
  "stateMode": 0,
  "customAclOsws": [],
  "syslog": false,
  "customAclStacks": []
}
```

**Important:** Gateway ACLs only support IP groups and IP-Port groups for **LAN-to-WAN** traffic. For LAN-to-LAN rules, use whole networks or Switch/EAP ACL types.
(A controller without an adopted gateway accepted IP groups in gateway LAN-to-LAN rules; this is unverified with a
real gateway and the role still refuses it.)

### Create Switch ACL with IP-Port Group (IP Group to IP-Port Group)
```
POST /api/v2/sites/{siteId}/setting/firewall/acls

Body: {
  "name": "tst_sw",
  "status": true,
  "policy": 0,
  "protocols": [256],
  "sourceType": 1,  # 1=IP group (type=0)
  "sourceIds": ["000000000000000000000005"],  # IP group ID
  "destinationType": 2,  # 2=IP-Port group (type=1)
  "destinationIds": ["000000000000000000000004"],  # IP-Port group ID
  "bindingType": 0,
  "customAclPorts": [],
  "type": 1,  # 1=Switch ACL
  "biDirectional": false,
  "ipSec": 0,
  "customAclOsws": [],
  "syslog": false,
  "customAclStacks": [],
  "etherType": {
    "enable": false
  }
}
```

### Create EAP ACL with IP-Port Groups
```
POST /api/v2/sites/{siteId}/setting/firewall/acls

Body: {
  "name": "tst_eap",
  "status": true,
  "policy": 0,
  "protocols": [256],
  "sourceType": 2,  # 2=IP-Port group (type=1)
  "sourceIds": ["000000000000000000000004"],  # IP-Port group ID
  "destinationType": 2,  # 2=IP-Port group (type=1)
  "destinationIds": ["000000000000000000000001"],  # IP-Port group ID
  "type": 2,  # 2=EAP ACL
  "ipSec": 0,
  "customAclOsws": [],
  "syslog": false,
  "customAclStacks": []
}
```

**Source/Destination Type Values:**
- `0` = Network (VLAN)
- `1` = IP Group (group type=0)
- `2` = IP-Port Group (group type=1) - a network id sent as type 2 → `-33603 Source or Destination entry does not exist.`
- `5` = Gateway management (destination, `destinationIds: []`)
- `3`, `4` = unknown (3 is some other object type: a network id → `-33603`; 4 → `-1001`). There is no known MAC type.

### Create ACL - response and GET shape
```
POST /api/v2/sites/{siteId}/setting/firewall/acls
Body: {"name": "Example-Rule", "type": 0, "status": true, "policy": 1, "protocols": [17, 6],
       "sourceType": 0, "sourceIds": ["000000000000000000000003"],
       "destinationType": 0, "destinationIds": ["000000000000000000000004"],
       "direction": {"wanInIds": [], "vpnInIds": [], "lanToWan": false, "lanToLan": true},
       "biDirectional": false, "ipSec": 0, "stateMode": 0, "syslog": false,
       "customAclOsws": [], "customAclStacks": []}
Response: {"errorCode": 0, "msg": "Success.", "result": null}      # no id: re-list and find by type + name

GET /api/v2/sites/{siteId}/setting/firewall/acls?currentPage=1&currentPageSize=200&type=0
result.data[]:
{"id": "000000000000000000000020", "siteId": "000000000000000000000001", "entryId": 123456789,
 "name": "Example-Rule", "type": 0, "index": 1, "status": true, "policy": 1, "protocols": [17, 6],
 "sourceType": 0, "sourceIds": ["000000000000000000000003"],
 "destinationType": 0, "destinationIds": ["000000000000000000000004"],
 "direction": {"wanInIds": [], "vpnInIds": [], "lanToWan": false, "lanToLan": true},
 "stateMode": 0, "syslog": false, "existSyslog": false, "resource": 0,
 "customAclDevices": [], "customAclPorts": []}
# Switch (type 1) additionally: "bindingType": 0, "etherType": {"enable": false}
```

**Notes (controller 6.3.0.111):**
- GET never returns `biDirectional`, `ipSec`, `customAclOsws` or `customAclStacks`.
- `direction` and `stateMode` are echoed as sent and are missing from GET when they were not sent.
- Types, policy and source/destination types sent as strings come back as ints.
- `protocols`, `sourceIds` and `destinationIds` keep the order they were sent in.
- There is no GET by id (`-1600`). The list accepts `currentPageSize` up to at least 1000 and carries capability
  flags (`supportLanToLan`, `supportIpv6`, `existIpPortGroup`, ...).
- PUT replaces the whole rule: omitted fields are reset (a gateway PUT without `stateMode` or `wanInIds`/`vpnInIds`
  drops them from GET; `syslog` falls back to `false`), `index` is kept, and an `index` in the body is ignored.
- Names are unique per ACL type (`-33006 This name already exists in this site.`). The same name in another type is allowed.
- `biDirectional: true` on POST (gateway/switch) creates a second rule `<name>_reverse` with source and destination
  swapped, at the next index.
  - It happens on POST only. PUT neither creates nor deletes the twin, and changes don't propagate to it.
  - Deleting the original leaves the twin.
  - `_reverse` is reserved for user names (`-33607`).
  - EAP with `biDirectional: true` → `-1001`.
- Gateway rules:
  - The gateway requires `direction` (switch/EAP accept a body without it).
  - `lanToLan` and `lanToWan` both true → `-1001`.
  - The same network on both sides of LAN-to-LAN → `-33750`.
  - WAN-in rules (`wanInIds` = WAN `portUuids`) accept an IP group destination but not a network (`-33601 Invalid Destination Type`).
- `stateMode` 0, 2 and 3 are accepted; 1 needs a `states` field (`-33659`).
- Switch `etherType`: `{"enable": true, "value": "0800"}` (4 hex digits, no `0x`); `{"enable": true}` without a value → `-1`.
- A switch `bindingType` cannot be changed by PUT (`-33616`). `bindingType: 1` needs `customAclPorts` (`-33610`).
- EAP with source/destination type 3 or 4 and `[]` → `-33609 Choose the source and destination.`

**ACL Type Values:**
- `0` = Gateway ACL (inter-VLAN routing, LAN-to-WAN)
- `1` = Switch ACL (switch-level filtering)
- `2` = EAP ACL (access point filtering)

## Port Forwarding

### List Port Forwards
```
GET /api/v2/sites/{siteId}/setting/transmission/portForwardings?currentPage=1&currentPageSize=50
```

### Create Port Forward
```
POST /api/v2/sites/{siteId}/setting/transmission/portForwardings

Body: {
  "name": "Rule-Name",
  "externalPort": "443",
  "forwardIp": "192.168.10.100",
  "forwardPort": "4443",
  "protocol": 1,  # 0=ALL, 1=TCP, 2=UDP
  "status": true,
  "dMZ": false,
  "from": 0,
  "interfaceWanPortId": ["1_<uuid>"],
  "virtualWanId": []
}
```

### Update Port Forward
```
PUT /api/v2/sites/{siteId}/setting/transmission/portForwardings/{id}
```

### Delete Port Forward
```
DELETE /api/v2/sites/{siteId}/setting/transmission/portForwardings/{id}
```

## DHCP Reservations

### List DHCP Reservations
```
GET /api/v2/sites/{siteId}/setting/service/dhcp?currentPage=1&currentPageSize=10&searchKey=

Response: {
  "result": {
    "data": [
      {
        "id": "<reservation-id>",
        "netId": "<network-id>",
        "mac": "AA-BB-CC-DD-EE-FF",
        "ip": "192.168.10.100",
        "clientName": "hostname",
        "description": "Device description",
        "status": true,
        "netName": "VLAN-Name",
        "options": []
      }
    ]
  }
}
```

### Create DHCP Reservation
```
POST /api/v2/sites/{siteId}/setting/service/dhcp

Body: {
  "netId": "<network-id>",
  "mac": "AA-BB-CC-DD-EE-FF",
  "clientName": "hostname",
  "ip": "192.168.10.100",
  "ipStart": 3232238080,  # DHCP pool start (integer)
  "ipEnd": 3232238335,    # DHCP pool end (integer)
  "description": "Device description",
  "status": true,
  "options": []
}
```

### Update DHCP Reservation
```
PUT /api/v2/sites/{siteId}/setting/service/dhcp/{mac}

Body: {
  "netId": "<network-id>",
  "mac": "AA-BB-CC-DD-EE-FF",
  "clientName": "hostname",
  "ip": "192.168.10.100",
  "ipStart": 3232238080,
  "ipEnd": 3232238335,
  "description": "Device description",
  "status": true,
  "options": []
}
```

### Delete DHCP Reservation
```
DELETE /api/v2/sites/{siteId}/setting/service/dhcp/{mac}
```

**Notes:**
- MAC address format: Dashes (AA-BB-CC-DD-EE-FF), not colons
- MAC address in URL for update/delete operations
- ipStart/ipEnd: Integer representation of DHCP pool range
  - Example: 192.168.10.1 = 3232238081 (192.168.10.0 = 3232238080)
  - Calculation: (192 << 24) + (168 << 16) + (10 << 8) + 1
  - The role and omada-api pass the network's `dhcpSettings.ipRangeStart` / `ipRangeEnd` through unchanged
- Changing a reservation's IP: the role and omada-api (with auto-cleanup) delete and recreate it, deletes first,
  so two devices can swap IPs

## Sites

### Create Site
```
POST /api/v2/sites

Body: {
  "name": "Test-Site",
  "region": "Czechia",
  "timeZone": "Europe/Prague",
  "scenario": "Home",
  "deviceAccountSetting": {
    "username": "device",
    "password": "SecurePassword123!"
  },
  "tagIds": [],
  "supportES": false,
  "supportL2": true
}

Response: {
  "errorCode": 0,
  "msg": "Success.",
  "result": {
    "id": "<site-id>",
    "name": "Test-Site",
    ...
  }
}
```

### Delete Site
```
DELETE /api/v2/sites/{siteId}
```

**Notes:**
- Device account credentials required for site creation
- Password must meet complexity requirements (mixed case, numbers, symbols)
- `supportL2`: Layer 2 support (switches)
- `supportES`: Enterprise support

## WireGuard VPN

Endpoints verified on a site without a gateway device (`/setting/vpn/wireguard` returns
`errorCode -1600 Unsupported request path`).

### List WireGuard Servers
```
GET /api/v2/sites/{siteId}/setting/wireguard?currentPage=1&currentPageSize=50
```

### Create / Update / Delete WireGuard Server
```
POST   /api/v2/sites/{siteId}/setting/wireguard
PUT    /api/v2/sites/{siteId}/setting/wireguard/{serverId}
DELETE /api/v2/sites/{siteId}/setting/wireguard/{serverId}

Body: {
  "name": "<name>", "mtu": 1420, "listenPort": 51820,
  "privateKey": "<base64 key>", "localIp": "10.99.0.1", "status": true
}

Create response: {"errorCode": 0, "msg": "Success.", "result": "<new-server-id>"}

List item keys: id, name, mtu, listenPort, localIp, status, privateKey (clear text), publicKey (derived)
```
`localIp` is a plain address; CIDR notation is rejected (`-1001 invalid local ip address`).

### WireGuard Peers
```
GET    /api/v2/sites/{siteId}/setting/wireguard/peer?currentPage=1&currentPageSize=50
POST   /api/v2/sites/{siteId}/setting/wireguard/peer
PUT    /api/v2/sites/{siteId}/setting/wireguard/peer/{peerId}
DELETE /api/v2/sites/{siteId}/setting/wireguard/peer/{peerId}

Body: {
  "name": "<name>", "interfaceId": "<server-id>", "publicKey": "<base64 key>",
  "allowAddress": ["10.99.0.2/32"], "keepAlive": 25, "status": true,
  "presharedKey": "<base64 key>"  # optional
}

List item keys: id, name, interfaceId, interfaceName, publicKey, allowAddress, keepAlive, status, existDomain,
presharedKey (clear text, only if one was set)
```
Two peers of one server cannot share a `publicKey`: `-43205 The public key of the WireGuard peer for the same
interface already exists.` A site without a gateway accepts servers and peers.

### Delete errors
Delete calls return HTTP 200 with a non-zero `errorCode` when the object is still referenced, e.g.
`-33243 The LAN network referenced by the SSID cannot be deleted.`

## mDNS Forwarding Rules

### List mDNS Rules
```
GET /api/v2/sites/{siteId}/setting/service/mdns?currentPage=1&currentPageSize=10

Response: {
  "errorCode": 0,
  "msg": "Success.",
  "result": {
    "totalRows": 1,
    "data": [
      {
        "id": "<rule-id>",
        "name": "mDNS forward",
        "status": true,
        "type": 1,
        "osg": {
          "profileIds": ["buildIn-1", "buildIn-2", ...],
          "serviceNetworks": ["<network-id>"],
          "clientNetworks": ["<network-id>", "<network-id>"]
        },
        "resource": 0
      }
    ],
    "apRuleNum": 0,
    "osgRuleNum": 1,
    "apRuleLimit": 16,
    "osgRuleLimit": 20
  }
}
```

### Create mDNS Rule
```
POST /api/v2/sites/{siteId}/setting/service/mdns

Body: {
  "name": "mDNS forward",
  "status": true,
  "type": 1,
  "osg": {
    "profileIds": ["buildIn-1", "buildIn-2", "buildIn-3", "buildIn-4", "buildIn-5",
                   "buildIn-6", "buildIn-7", "buildIn-8", "buildIn-9", "buildIn-10"],
    "serviceNetworks": ["<network-id>"],
    "clientNetworks": ["<network-id>", "<network-id>"]
  }
}
```

### Update mDNS Rule
```
PUT /api/v2/sites/{siteId}/setting/service/mdns/{ruleId}

Body: Same structure as create
```

### Delete mDNS Rule
```
DELETE /api/v2/sites/{siteId}/setting/service/mdns/{ruleId}
```

**Notes:**
- mDNS is configured as rules (similar to ACL rules)
- `type`: 1 = Gateway (OSG)
- `profileIds`: Built-in service profiles (buildIn-1 to buildIn-10)
  - Common services: AirPlay, Chromecast, Spotify Connect, etc.
- `serviceNetworks`: Network IDs where services are located (e.g., IoT VLAN with smart devices)
- `clientNetworks`: Network IDs where clients are located (e.g., Trusted/Guests VLANs with phones/laptops)
- Forwards mDNS/Bonjour traffic between client and service networks
- The list is paged (`currentPage`, `currentPageSize`); a 404 means the controller version has no mDNS API (the role
  skips with a warning, omada-api skips silently)
- The `multicast_services` role and omada-api find the rule by `name` (`rule_name`, default `mDNS forward`), create it
  when missing and `PUT` it only when `status`, `type`, `osg.profileIds`, `osg.serviceNetworks` or
  `osg.clientNetworks` differ from what the controller returns (lists compare with the same order; other keys are
  ignored). They never `DELETE` a rule. `POST` and `PUT` bodies are the one shown above (`PUT` takes the same body)

## Firewall ACL - Reorder Rules

**Endpoint:** `POST /api/v2/sites/{site}/cmd/acls/modifyIndex`

**Description:** Reorder firewall ACL rules by updating their index positions. Rules are evaluated in order by index (lower index = evaluated first).

**Request Body:**
```json
{
  "indexes": {
    "rule_id_1": new_index,
    "rule_id_2": new_index
  },
  "type": 0  // 0=Gateway, 1=Switch, 2=EAP
}
```

**Example - swap the rules at slots 3 and 1 of the EAP list:**
```json
{
  "indexes": {
    "000000000000000000000021": 3,
    "000000000000000000000023": 1
  },
  "type": 2
}
```

**Notes (controller 6.3.0.111):**
- A new rule is always appended at the end of its type (an `index` in the POST body is ignored).
- Indexes are 1-based and per type. They are compacted after a delete. GET returns the list sorted by `index`.
- The `indexes` values must be **exactly the set of indexes the listed rules currently hold** (a permutation among
  their own slots); rules not listed keep their slots.
  - Example: rules at 1 and 3 can be swapped with `{A: 3, C: 1}`.
  - `{A: 1, C: 2}` while another rule holds 2 → `-1001 Invalid request parameters.` and nothing moves.
  - Sending all rules of the type with 1..n always works.
  - String values are accepted. 0-based, sparse, duplicate or out-of-range values → `-1001`.
  - An id of another type → `-1001`. An empty map is a no-op.
- Errors come as HTTP 200 with `errorCode != 0`.
- The role assigns the managed rules' current slots (sorted) to them in config order, so unmanaged rules keep their
  positions.
  The omada-api service does the same after its creates (a created rule has no id in the POST response: it re-lists
  the type and finds the rule by name), then re-lists again to check that the order took effect.

## OpenAPI with the web session: paging

Both OpenAPI bases (`/openapi/v1`, `/openapi/v2`) work with the web login session when the request carries
`omada-request-source: web-local`. Paging differs from web v2: `page` / `pageSize` (1-1000) instead of
`currentPage` / `currentPageSize`, as query parameters on GET and in the body of v2 POST reads. The result shape is
the same: `{"totalRows", "currentPage", "currentSize", "data": []}`.

Paths and response shapes below are *verified* on controller 6.3.0.111 unless marked *unverified*. The values in
the examples are placeholders, not recorded data.

## Switch Ports

Observed on an "Easy Managed" / "Agile" (ES) series switch (`"es": true`). JetStream switches may differ.

### Switch detail and ports (web v2)
```
GET /{omadacId}/api/v2/sites/{siteId}/switches/<switch-mac>
GET /{omadacId}/api/v2/sites/{siteId}/switches/<switch-mac>/ports
GET /{omadacId}/api/v2/sites/{siteId}/switches/<switch-mac>/ports/{port}
```
The switch detail has `devCap` (supported features), `ports[]` and `uplinkPort`. One port (shortened):
```json
{"port": 3, "standardPort": {"unit": 1, "slot": 0, "port": 3}, "switchMac": "AA-BB-CC-DD-EE-01", "name": "PC",
 "disable": false, "operation": "switching",
 "profileId": "<profile-id>", "profileOverrideEnable": true, "profileVlanOverrideEnable": true,
 "nativeNetworkId": "<network-id>", "networkTagsSetting": 2, "networkMode": 1,
 "tagNetworkIds": ["<network-id-2>"], "untagNetworkIds": ["<network-id>"], "tagIds": [],
 "poe": 1, "supportPoe": true, "linkSpeed": 0, "duplex": 0, "igmpFastLeaveEnable": false, "eeeEnable": false,
 "flowControlEnable": false, "bandWidthCtrlType": 0, "portIsolationEnable": false, "loopbackDetectEnable": false,
 "spanningTreeEnable": false,
 "portStatus": {"linkStatus": 1, "linkSpeed": 3, "duplex": 2, "poePower": 0.0}}
```
- `networkTagsSetting`: 0 allow all (trunk), 1 block all (access), 2 custom (`tagNetworkIds`).
- `networkMode` (1 trunk, 0 access) is derived from it. `untagNetworkIds` is derived too, and the list endpoint
  returns it empty for access ports.
- `portSpeedCap` comes back in a random order on every read.
- `tagIds` are port labels, not VLANs.

OpenAPI `GET /openapi/v1/{omadacId}/sites/{siteId}/switches/<switch-mac>` refuses an ES switch with
`errorCode -39742`, and `POST .../switches/ports/select` returns `[]` for it.

### Update a port
```
PATCH /openapi/v1/{omadacId}/sites/{siteId}/switches/<switch-mac>/ports/{port}
```
```json
{"name": "PC", "profileId": "<profile-id>", "profileOverrideEnable": true, "profileVlanOverrideEnable": true,
 "operation": "switching", "nativeNetworkId": "<network-id>", "networkTagsSetting": 1, "tagIds": [],
 "linkSpeed": 0, "duplex": 0, "igmpFastLeaveEnable": false, "poe": 1, "flowControlEnable": false,
 "eeeEnable": false, "bandWidthCtrlType": 0, "portIsolationEnable": false, "loopbackDetectEnable": false,
 "spanningTreeEnable": false}
```
Custom trunk: `"networkTagsSetting": 2, "tagNetworkIds": ["<network-id-2>"]`. PoE off: `"poe": 0`.

**Always send the full body.** A partial PATCH is destructive: `{"name", "profileId"}` alone renamed the port but
also reset `profileOverrideEnable` to `false` and dropped `topoNotifyEnable` (missing booleans count as `false`).
All keys above exist under the same name at the top level of the port detail (`portStatus.linkSpeed` / `duplex`
are the negotiated link, not the setting). So: read the detail, overlay the change, PATCH.

The VLAN override cannot be turned off on a port whose profile has VLAN configuration disabled (seen with the
built-in `All`): `profileVlanOverrideEnable: false` gives `errorCode -39840`, "When the VLAN configuration in the
profile bound to the port is disabled, the VLAN configuration of the port cannot follow the profile." Nothing is
changed.

Related switch detail keys: `es`, `statusCategory` (1 connected), `uplinkPort`, `downlinkList[].port`.

### LLDP neighbours
```
GET /openapi/v1/{omadacId}/sites/{siteId}/switches/<switch-mac>/lldp-neighbors?page=1&pageSize=100
data: [{"portId": 2, "standardPortIndex": {}, "systemName": "<neighbour>", "neighborPortId": "<id>",
        "capabilities": "<text>", "deviceId": "<id>"}]
```

## LAN (port) profiles

```
GET /openapi/v1/{omadacId}/sites/{siteId}/lan-profiles?page=1&pageSize=100
GET /openapi/v2/{omadacId}/sites/{siteId}/lan-profiles?page=1&pageSize=100
```
```json
{"id": "<profile-id>", "name": "All", "flag": 0, "prohibitModify": false, "poe": 2, "networkTagsSetting": 0,
 "nativeNetworkId": "<network-id>", "tagNetworkIds": [], "untagNetworkIds": []}
```
`poe`: 0 off, 1 on, 2 don't modify. `flag`: 0 built-in. *Unverified* (static): the meaning of the `poe` values,
`flag` 1 (created per network) and 2 (user).
*Unverified* (from the UI bundle): writes use `POST /openapi/v2/.../lan-profiles` and `PATCH` / `DELETE .../{id}`.

## Clients

### List all clients (a read, although it is a POST)
```
POST /openapi/v2/{omadacId}/sites/{siteId}/clients
{"page": 1, "pageSize": 100, "scope": 0}
```
`scope`: 0 all, 1 online (default), 2 offline, 3 blocked. Optional `"filters": {"deviceMac": ["<switch-mac>"]}`.
Wired client (shortened):
```json
{"mac": "AA-BB-CC-DD-EE-10", "name": "<name>", "hostName": "<hostname>", "ip": "192.0.2.10", "vendor": "<vendor>",
 "wireless": false, "active": true, "lastSeen": 1700000000000, "uptime": 0, "vid": 20, "networkName": "IoT",
 "switchMac": "AA-BB-CC-DD-EE-01", "switchName": "<switch>", "port": 3, "standardPort": "3"}
```
On a site without an Omada gateway wired clients have no `ip`.
Wireless clients have `apMac`, `apName`, `ssid`, `rssi`, `channel`, `radioId` instead of the switch fields. Clients
cabled to a gateway port have no location at all. Several clients can share one switch port.

Scope 0 also lists MACs the controller only knows from settings (seen with DHCP reservations): `active: false`,
`lastSeen: 0` (never connected), no `ip`, `vendor` "Unknown".

`GET /openapi/v1/.../clients` and web v2 `GET .../clients` return online clients only; web v2 `insight/clients`
has no switch or port fields.

## Devices

### Adopted and pending devices
```
GET /openapi/v1/{omadacId}/sites/{siteId}/devices?page=1&pageSize=100
GET /openapi/v1/{omadacId}/sites/{siteId}/grid/devices/pending?page=1&pageSize=100
GET /{omadacId}/api/v2/grid/devices/adopted?currentPage=1&currentPageSize=100     (all sites)
```
```json
{"mac": "AA-BB-CC-DD-EE-01", "name": "<name>", "type": "switch", "model": "<model>", "modelVersion": "1.0",
 "ip": "192.0.2.2", "status": 1, "detailStatus": 14, "firmwareVersion": "<version>", "sn": "<serial>",
 "uptime": "1day 2h", "lastSeen": 1700000000000}
```
*Unverified* (static): OpenAPI `status`: 0 disconnected, 1 connected, 2 pending, 3 heartbeat missed, 4 isolated (web v2 calls this
`statusCategory`). The list has no uplink fields.

### Uplinks (a read)
```
POST /openapi/v1/{omadacId}/sites/{siteId}/devices/uplink-info
{"deviceMacs": ["AA-BB-CC-DD-EE-01"]}

result: [{"deviceMac": "AA-BB-CC-DD-EE-01", "uplinkDeviceMac": "AA-BB-CC-DD-EE-02",
          "uplinkDeviceName": "<gateway>", "uplinkDevicePort": "<port-name>", "linkSpeed": 3, "duplex": 2}]
```
`uplinkDevicePort` is a port name string. The gateway's own entry has only `deviceMac`.

### Topology
```
GET /{omadacId}/api/v2/sites/{siteId}/topology
```
`result.topologyArray`: tree rooted at the gateway (`wanPorts`, `lanPorts`, `successors`); a device's
`wireUpLink.upLinkPort` names the parent's port.

