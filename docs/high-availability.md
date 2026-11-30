# High availability

Run two shadowdhcp servers active-active and have the relay send every request to both. Both servers answer every request with identical responses, and the client takes whichever arrives first. The servers never talk to each other.

## Why no sync is needed

shadowdhcp has two kinds of state:

* **Reservations** are deterministic. If both servers load the same reservations, they give the same answers.
* **The mac → option82 cache** (used to match DHCPv6 clients via their DHCPv4 Option 82) is learned only from relayed DHCPv4 traffic. Each server receives the same requests, so each builds the cache on its own. The caches can briefly differ, after a restart or when one server misses a packet, but they converge within one DHCPv4 T2 (about 52 minutes with the default lease), because every client rebinds through the relay. Until then, a server that missed a REQUEST from a client that moved to another port keeps the old binding, and the two servers can answer that client's DHCPv6 differently.

If one server restarts, its cache is empty until clients renew, but its peer still has a warm cache and keeps answering. The restarted server stays silent on any DHCPv6 Renew or Rebind it can't match, rather than replying `NoBinding`. A `NoBinding` would race the warm peer's Reply and revoke the client's lease, and a relay that installs routes for delegated prefixes could withdraw the route. See [Lease times](configuration.md#lease-times).

## Requirements

1. **Identical `ids.json` on both servers** (see below).
2. **Identical reservations on both servers.** Run your reservation pusher on each server and send `replace` to both. If the reservations differ, clients get conflicting answers. While a `replace` has reached one server but not the other, added and deleted reservations are harmless, because a server that can't match a renewing client stays silent and the other server's answer stands. A changed reservation can briefly get two different answers. In DHCPv4, the server still holding the old reservation NAKs the client's REQUEST while the other ACKs it, so the client may loop until both servers have the update. Push to both servers back to back. Also avoid overlapping reservations when using several `mac_extractors` (see [MAC extractors](configuration.md#mac-extractors)).
3. **Identical `config.json`**, apart from bind addresses and similar per-host settings.
4. **The relay forwards to both servers.**

## Why both servers need the same IDs

A client sends some messages to one specific server by naming that server's identifier in the request. A server that sees another server's identifier ignores the message.

* **DHCPv4:** After receiving offers, the client sends a REQUEST naming the server it picked. With different IDs, the other server drops that REQUEST and **does not learn the mac → option82 binding** until the client's first rebind, 0.875 × the v4 lease later.
* **DHCPv6:** Requests and Renews carry the server DUID. With different DUIDs, a client bound to a dead server keeps sending Renews that the surviving server rejects. Failover then waits for the client's Rebind at T2, which can take hours. With a shared DUID, the surviving server answers the next Renew.

With shared IDs, the pair looks like a single server to clients. The DHCPv4 server ID doesn't have to be reachable: shadowdhcp only answers relayed requests, so clients renew by rebinding through the relay, never by unicast.

```json
{
    "v4": "10.0.11.19",
    "v6": "00:03:00:01:11:22:33:44:55:66"
}
```

Copy this same file to both servers.

## Relay configuration

### Standards

No RFC requires a relay to forward to more than one server, but the specs describe it and most relays support it:

* **DHCPv4:** [RFC 2131 §1.5](https://www.rfc-editor.org/rfc/rfc2131#section-1.5) adopts the BOOTP relay behaviour from [RFC 1542 §4.1.1](https://www.rfc-editor.org/rfc/rfc1542#section-4.1.1). RFC 1542 requires the relay destination to be configurable and calls "a configurable list of destination IP addresses" good flexibility. It also requires every request from a given client to go to "the same destination (or set of destinations)", which rules out round-robin relays.
* **DHCPv6:** [RFC 8415 §19](https://www.rfc-editor.org/rfc/rfc8415#section-19) says the relay "SHOULD be configured to use a list of destination addresses".
* **Duplicate replies:** [RFC 2131 §1.6](https://www.rfc-editor.org/rfc/rfc2131#section-1.6) says a client "must be prepared to receive multiple responses" and expects "multiple, overlapping DHCP servers to enhance reliability". DHCPv6 clients likewise collect Advertises from multiple servers. Two identical replies are therefore normal client behaviour.

### MikroTik RouterOS

The `dhcp-server` property takes a list. The relay doesn't choose between servers; it forwards every request to all of them.

```
/ip dhcp-relay
add name=relay-vlan100 interface=vlan100 local-address=100.100.1.1 \
    dhcp-server=10.0.11.20,10.0.11.21 add-relay-info=yes disabled=no

/ipv6 dhcp-relay
add name=relay6-vlan100 interface=vlan100 \
    dhcp-server=2001:db8:11::20,2001:db8:11::21 disabled=no
```

The DHCPv6 relay installs a route for each delegated prefix it sees in a Reply, so IA_PD works without any routing on the server side.

If a relay can only forward DHCPv6 to one server, put the pair behind a VRRP address for DHCPv6 only. DHCPv6 only reads the option82 cache, and DHCPv4 fan-out keeps the cache warm on both servers, so whichever server holds the VRRP address can answer.

### Ubiquiti EdgeRouter (EdgeOS)

EdgeOS's relay is ISC `dhcrelay`, which also forwards each request to every configured server. Set `server` once for each server:

```
set service dhcp-relay interface eth1
set service dhcp-relay interface eth0
set service dhcp-relay server 10.0.11.20
set service dhcp-relay server 10.0.11.21
set service dhcp-relay relay-options relay-agents-packets discard
```

On EdgeOS, the uplink interface toward the servers (`eth0` above) must also be listed under `dhcp-relay interface`.

Only DHCPv4 is practical on EdgeOS. ISC `dhcrelay` forwards DHCPv6 but doesn't install routes for delegated prefixes, so a client would receive an IA_PD that never gets routed to it.

## Monitoring

* Both servers log analytics events, so each transaction appears twice, once from each server. In ClickHouse, the `host_name` column tells them apart. The TCP event stream has no host field; tell the servers apart by which server's stream an event came from.
* After a restart, expect `NoReservation` failures for Renew and Rebind on the restarted server until DHCPv4 clients have rebound, about 0.875 × the v4 lease.
* Use `status` on the management socket on each server to compare `reservation_count`. Alert if the two counts differ.
