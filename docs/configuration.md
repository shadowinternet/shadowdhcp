# Configuration

Configuration is split across two files in the config directory (default current directory, override with `--configdir /etc/shadowdhcp`):

- `config.json` - server-wide configuration, requires restart on change
- `ids.json` - DHCP server identifiers, requires restart on change

## ids.json

Server identifiers used in DHCP responses. These should be stable across restarts. In a [high availability](high-availability.md) pair, both servers must use the same identifiers.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `v4` | IPv4 address | Yes | Server identifier for DHCPv4 responses. |
| `v6` | DUID | Yes | Server DUID for DHCPv6 responses. |

Example:

```json
{
    "v4": "10.0.11.19",
    "v6": "00:03:00:01:11:22:33:44:55:66"
}
```

## config.json

### Required fields

| Field | Type | Description |
|-------|------|-------------|
| `dns_v4` | Array of IPv4 addresses | IPv4 DNS servers to send to clients. Must contain at least one entry. |
| `dns_v6` | Array of IPv6 addresses | IPv6 DNS servers to send to clients. Must contain at least one entry. |
| `subnets_v4` | Array of subnet objects | IPv4 subnets the server will serve. See [Subnets](#subnets) below. |

### Optional fields

| Field | Type | Default | Description |
|-------|------|---------|-------------|
| `option82_extractors` | Array of strings | `[]` | Option 82 extractors for DHCPv4 reservation matching. See [reservations](reservations.md). |
| `option1837_extractors` | Array of strings | `[]` | Option 18/37 extractors for DHCPv6 reservation matching. See [reservations](reservations.md). |
| `mac_extractors` | Array of strings | `["client_linklayer_address"]` | Methods for extracting MAC addresses from DHCPv6 messages. See [MAC extractors](#mac-extractors). |
| `v4_lease_time` | Integer (seconds) | `3600` | DHCPv4 lease time. T1 and T2 are derived from this (RFC 2131: T1 = 0.5·lease, T2 = 0.875·lease). |
| `v6_lease_time` | Integer (seconds) | `12 * v4_lease_time` | DHCPv6 valid lifetime. Preferred/T1/T2 are derived (RFC 8415: preferred = 0.5·valid, T1 = 0.5·preferred, T2 = 0.8·preferred). See [Lease times](#lease-times) for why the v6 default is much longer than v4. |
| `logging` | Object | If not present, logs to stdout at INFO | Log level and sinks: stdout, rotating file. See [logging](logging.md). |
| `events` | Object | `{}` | DHCP event sinks: TCP address and/or ClickHouse connection, plus shared queue sizing. See [events](events.md) and [ClickHouse](#clickhouse). |
| `mgmt_address` | Socket address | None | Address for the management socket. Must be a loopback address (127.0.0.1 or [::1]) — the interface has no authentication. See [management](management.md#security). |
| `v4_bind_address` | Socket address | `"0.0.0.0:67"` | Address to bind the DHCPv4 server. |
| `v6_bind_address` | Socket address | `"[::]:547"` | Address to bind the DHCPv6 server. |

### ClickHouse

The `events.clickhouse` block holds the connection details; its presence enables the sink. Once present, events insert into `dhcp.events_v4` / `dhcp.events_v6`.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `url` | string | Yes | Base URL of the ClickHouse HTTP interface (e.g., `"https://clickhouse.example.com"`). |
| `user` | string | Yes | Writer account username. |
| `password` | string | Yes | Writer account password. |
| `database` | string | No | Target database. Default `"dhcp"`. |
| `hostname` | string | No | Logical hostname written into the `host_name` column on event rows. Default: contents of `/etc/hostname`. |

### Lease times

The opt82→mac binding cache is in-memory only — it's repopulated as v4 clients renew. If the server restarts, the cache is empty until each v4 client transacts again. Until then, any v6 reservation that matches purely via opt82 (no DUID, no opt18/37, no MAC) cannot be served.

The default `v6_lease_time = 12 * v4_lease_time` makes that window harmless. The server ignores unicast DHCPv4 renewals (they carry no relay information), so v4 clients refill the cache when they rebind through the relay at T2, 0.875 × the v4 lease: about 52 minutes with the default 1 hour lease. A v6 client renews at T1, a quarter of the valid lifetime (3 hours by default), so it always has at least 9 hours of lease left, far longer than the refill window. A client whose Renew falls inside the window gets no reply, retransmits, and is answered once its router's next v4 rebind fills the cache. No v6 lease expires.

This works because the server stays silent on any DHCPv6 Renew or Rebind it can't match to a reservation, instead of replying `NoBinding` as RFC 8415 §18.3.4 specifies for Renew. A miss isn't authoritative: a cold cache, or an HA peer that hasn't learned the client yet, can't tell "no reservation" from "not learned yet", and a `NoBinding` would revoke a lease that is still valid. The trade-off is that deleting or reassigning a reservation doesn't revoke the old client's v6 lease; it runs out at its valid lifetime instead (up to 12 hours by default). If you move an address or prefix to another customer, the old customer can keep using it until then, and the relay may keep its route. Hold reclaimed v6 addresses and prefixes for one `v6_lease_time` before reassigning them, or shorten `v6_lease_time`. DHCPv4 behaves the same way, with its shorter lease.

If you don't use opt82-only reservations, the multiple is irrelevant; set whatever lease times suit you.

### Subnets

Each subnet object in `subnets_v4` defines a network the server will respond to.

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `net` | CIDR notation | Yes | The subnet in CIDR notation (e.g., `100.64.0.0/24`). |
| `gateway` | IPv4 address | Yes | Default gateway to send to clients. |
| `reply_prefix_len` | Integer (0-32) | No | Override the subnet mask sent in DHCP replies. Useful for L2 customer isolation where you want clients to think they're on a /32 but still use a larger allocation internally. |

Example subnet:

```json
{
    "net": "100.64.0.0/24",
    "gateway": "100.64.0.1",
    "reply_prefix_len": 32
}
```

### MAC extractors

Methods for extracting MAC addresses from DHCPv6 messages for reservation matching. Extractors are tried in order until one succeeds.

For each extractor, the server tries a direct MAC reservation and then the opt82→mac cache before moving on to the next extractor. With several extractors, if a client's extracted MACs match different reservations (one by MAC, another by Option 82 through the cache), the result depends on what's in the cache. A server with a cold cache can then pick a different reservation than a warm one, which matters in a [high availability](high-availability.md) pair. Avoid reservations that overlap like this.

| Extractor | Description |
|-----------|-------------|
| `client_linklayer_address` | Extract from RFC 6939 Client Link-Layer Address Option (Option 79). Most reliable; explicitly added by first-hop relay agent. |
| `peer_addr_eui64` | Extract from relay message peer address using EUI-64 reversal. Only works if client uses EUI-64 derived link-local address. |
| `duid` | Extract from client DUID (DUID-LLT type 1 or DUID-LL type 3). Least reliable; RFC 8415 warns MAC may have changed since DUID creation. |

## Minimal example

```json
{
    "dns_v4": ["8.8.8.8", "8.8.4.4"],
    "dns_v6": ["2001:4860:4860::8888", "2001:4860:4860::8844"],
    "subnets_v4": [
        {
            "net": "100.64.0.0/24",
            "gateway": "100.64.0.1"
        }
    ]
}
```

## Full example

```json
{
    "dns_v4": ["8.8.8.8", "8.8.4.4"],
    "dns_v6": ["2001:4860:4860::8888", "2001:4860:4860::8844"],
    "subnets_v4": [
        {
            "net": "100.64.0.0/22",
            "gateway": "100.64.0.1",
            "reply_prefix_len": 32
        },
        {
            "net": "100.64.4.0/24",
            "gateway": "100.64.4.1"
        }
    ],
    "option82_extractors": [
        "remote_only",
        "normalize_remote_mac",
        "circuit_and_remote"
    ],
    "option1837_extractors": [
        "remote_only",
        "interface_and_remote"
    ],
    "mac_extractors": [
        "client_linklayer_address",
        "peer_addr_eui64"
    ],
    "logging": {
        "level": "info",
        "stdout": false,
        "file": {
            "path": "/var/log/shadowdhcp/shadowdhcp.log",
            "max_files": 3
        }
    },
    "events": {
        "tcp": "127.0.0.1:9000",
        "clickhouse": {
            "url": "https://clickhouse.example.com",
            "user": "dhcp_writer",
            "password": "REPLACE_WITH_STRONG_PASSWORD"
        }
    },
    "mgmt_address": "127.0.0.1:8547",
    "v4_bind_address": "0.0.0.0:67",
    "v6_bind_address": "[::]:547"
}
```
