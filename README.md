# BPF filters for defenders

Capture filters for `tcpdump`, Wireshark and anything else built on libpcap, picked for threat hunting and incident response. Each one comes with what it catches and why you would care.

**Every filter here is tested.** For each one the repository holds packets that must match and packets that must not, and a script that runs them through `tcpdump`. A filter that compiles but matches the wrong thing does not get in.

## Use

```sh
sudo tcpdump -ni en0 'tcp[tcpflags] == 0'       # live
tcpdump -nr capture.pcap 'tcp[tcpflags] == 0'   # from a file, no root needed
```

Keep the single quotes: the shell would otherwise eat the brackets, `&` and `>`.

Four things to know before you paste:

- **These are triage filters, not detections.** BPF sees one packet at a time and keeps no state. A filter narrows a capture to the packets worth reading. Deciding whether they are an attack is still your job.
- **`tcp[...]`, `udp[...]` and `icmp[...]` only look inside IPv4.** The [IPv6](#ipv6) section shows the way around it.
- **VLAN tags shift every offset.** On a trunk, put `vlan and` in front of a filter.
- **192.0.2.x addresses are placeholders** for your own resolver and DHCP server.

Looking for the offset of a field that is not here? The [tcpdump BPF cheatsheet](../../../tcpdump-bpf-cheatsheet) maps every header byte to its filter expression.

<!-- catalog:start -->

## Scans and broken flag combinations

TCP flags are byte 13 of the TCP header. `tcp[tcpflags]` is that byte.

### Connection attempts

```
tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn
```

SYN without ACK: the first packet of every TCP connection. Count them per source to see a scan, or per destination to see what a host is trying to reach.

### Accepted connections

```
tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)
```

SYN-ACK: the answer of an open port. Captured on the way out of your network, it is an inventory of the services you expose.

### NULL scan

```
tcp[tcpflags] == 0
```

No flags at all. A healthy stack never sends this. Scanners do, because many stacks answer it with a reset on closed ports and with silence on open ones (`nmap -sN`).

### FIN scan

```
tcp[tcpflags] == tcp-fin
```

A FIN on its own, without ACK, so it belongs to no connection. The same trick as the NULL scan (`nmap -sF`).

### Xmas scan

```
tcp[tcpflags] & (tcp-fin|tcp-push|tcp-urg) == (tcp-fin|tcp-push|tcp-urg)
```

FIN, PSH and URG lit together (`nmap -sX`).

### SYN and FIN together

```
tcp[tcpflags] & (tcp-syn|tcp-fin) == (tcp-syn|tcp-fin)
```

Opening and closing in one segment is never legitimate. It is used to fingerprint operating systems and to slip past filters that only test the SYN bit.

### Resets

```
tcp[tcpflags] & tcp-rst != 0
```

Refused connections, the fallout of a scan, or resets injected by a middlebox. A burst from one host usually means it is being scanned.

### SYN carrying data

```
tcp[tcpflags] & tcp-syn != 0 and ip[2:2] - ((ip[0] & 0x0f) << 2) - ((tcp[12] & 0xf0) >> 2) > 0
```

Legitimate only with TCP Fast Open. Otherwise it is an evasion attempt or a covert channel. The arithmetic is the total IP length minus both header lengths.

## IP header oddities

### IP options present

```
ip[0] & 0x0f > 5
```

A header longer than five words. Options such as source routing and record route are almost extinct, so every hit deserves a look.

### Fragments

```
ip[6:2] & 0x3fff != 0
```

The more-fragments flag is set or the offset is not zero. Fragmentation is rare on modern networks and is a classic way to split a signature across packets.

### Reserved flag set

```
ip[6] & 0x80 != 0
```

The bit that must be zero (the "evil bit" of RFC 3514). Only a crafted packet has it.

### Low TTL

```
ip[8] < 5
```

Packets about to expire: traceroute, or probes that work out which hop is the firewall.

### Source equals destination

```
ip[12:4] == ip[16:4]
```

The "land" packet. Spoofed by definition.

### Impossible source address

```
ip[12] >= 224 or ip[12] == 127
```

Multicast, broadcast or loopback as the sender. Spoofed, or badly broken.

### Neither TCP, UDP nor ICMP

```
ip and not tcp and not udp and not icmp
```

Everything else that rides on IPv4: GRE, ESP, IP-in-IP, SCTP, IGMP. The list is short on most networks, so a newcomer stands out.

## Tunnels

### GRE, IP-in-IP and 6in4

```
ip proto 47 or ip proto 4 or ip proto 41
```

A packet wrapped in another packet passes every control that only reads the outer header.

### Teredo

```
udp port 3544
```

IPv6 tunnelled through NAT over UDP. It reaches IPv6 hosts from a network that only polices IPv4.

## ICMP

### Oversized ping

```
(icmp[icmptype] == icmp-echo or icmp[icmptype] == icmp-echoreply) and ip[2:2] > 128
```

A normal ping is 60 to 84 bytes. A bigger one carries something: an MTU test, or a tunnel such as ptunnel or icmpsh.

### ICMP that is not ping

```
icmp and icmp[icmptype] != icmp-echo and icmp[icmptype] != icmp-echoreply
```

Errors and control messages: unreachable, redirect, time exceeded.

### Redirects

```
icmp[icmptype] == icmp-redirect
```

Tells a host to use another gateway. Real ones are rare. Forged ones route a victim through the attacker.

### Port unreachable

```
icmp[icmptype] == icmp-unreach and icmp[icmpcode] == 3
```

What a closed UDP port answers. A stream of these towards one host is the echo of a UDP scan it is running.

### Timestamp and netmask requests

```
icmp[icmptype] == icmp-tstamp or icmp[icmptype] == icmp-maskreq
```

Old reconnaissance probes (`nmap -PP`, `nmap -PM`). Nothing modern needs them.

## DNS over UDP

The DNS header starts right after the 8-byte UDP header, so its two flag bytes are `udp[10]` and `udp[11]`.

### Queries only

```
udp dst port 53 and udp[10] & 0x80 == 0
```

The QR bit is clear. Half the volume of plain `port 53`, and all of what your hosts ask for.

### NXDOMAIN answers

```
udp src port 53 and udp[11] & 0x0f == 3
```

Response code 3, no such name. A host that collects many of these is guessing names: a domain generation algorithm, or someone enumerating your zone.

### Answers larger than 512 bytes

```
udp src port 53 and udp[4:2] > 520
```

Classic DNS fits in 512 bytes. A larger answer is EDNS, DNSSEC, the payload of an amplification attack, or the download half of a tunnel.

### Long queries

```
udp dst port 53 and udp[4:2] > 120
```

A heuristic. A query is the name plus about 30 bytes, so past 120 bytes the name is unusually long. That is what data smuggled out in subdomains looks like (iodine, dnscat2).

### Truncated answers

```
udp src port 53 and udp[10] & 0x02 != 0
```

The TC bit: the answer did not fit and the client will ask again over TCP. Normal in small numbers. In large numbers it goes with oversized records.

### Queries that bypass your resolver

```
udp dst port 53 and not dst host 192.0.2.53
```

Put your own resolver in place of 192.0.2.53. What remains are hosts with a hardcoded resolver: misconfiguration, or malware avoiding your DNS logs.

## Protocols on the wrong port

The TCP header has a variable length, stored in the high nibble of byte 12 as a count of 32-bit words. `((tcp[12] & 0xf0) >> 2)` turns it into bytes, which is the offset of the first payload byte. Every filter here reads the payload at that offset, so it follows the protocol wherever it runs.

### HTTP requests on any port

```
tcp[((tcp[12] & 0xf0) >> 2):4] = 0x47455420 or tcp[((tcp[12] & 0xf0) >> 2):4] = 0x504f5354
```

The payload starts with "GET " or "POST". Cleartext HTTP, whatever the port.

### HTTP requests away from port 80

```
(tcp[((tcp[12] & 0xf0) >> 2):4] = 0x47455420 or tcp[((tcp[12] & 0xf0) >> 2):4] = 0x504f5354) and not tcp port 80
```

Web requests to odd ports: admin panels, development servers, and malware checking in.

### SSH away from port 22

```
tcp[((tcp[12] & 0xf0) >> 2):4] = 0x5353482d and not tcp port 22
```

Both ends of SSH open with a banner that starts "SSH-". On another port it is a relocated server or a tunnel out.

### TLS ClientHello on any port

```
tcp[((tcp[12] & 0xf0) >> 2)] = 0x16 and tcp[((tcp[12] & 0xf0) >> 2) + 5] = 0x01
```

Record type 0x16 (handshake), and five bytes later handshake type 1. One packet per TLS connection: a cheap way to list who starts encrypted sessions, and where.

### TLS ClientHello from an old client

```
tcp[((tcp[12] & 0xf0) >> 2)] = 0x16 and tcp[((tcp[12] & 0xf0) >> 2) + 5] = 0x01 and tcp[((tcp[12] & 0xf0) >> 2) + 9:2] <= 0x0301
```

The version the client asks for sits nine bytes into the payload. 0x0301 is TLS 1.0, anything lower is SSL. TLS 1.2 and 1.3 clients both send 0x0303.

### Cleartext HTTP or SSH on port 443

```
tcp port 443 and (tcp[((tcp[12] & 0xf0) >> 2):4] = 0x47455420 or tcp[((tcp[12] & 0xf0) >> 2):4] = 0x504f5354 or tcp[((tcp[12] & 0xf0) >> 2):4] = 0x5353482d)
```

Port 443 is open through most firewalls, so it is where other protocols hide.

### RDP away from port 3389

```
tcp[((tcp[12] & 0xf0) >> 2):2] = 0x0300 and tcp[((tcp[12] & 0xf0) >> 2) + 5] = 0xe0 and not tcp port 3389
```

A TPKT header (03 00) followed by an X.224 connection request (0xe0): the first packet of a remote desktop session. On another port, somebody moved the service or is tunnelling it.

### SMB version 1

```
tcp port 445 and tcp[((tcp[12] & 0xf0) >> 2) + 4:4] = 0xff534d42
```

After the 4-byte NetBIOS length comes the magic 0xff "SMB". SMB 2 and 3 use 0xfe. Anything still speaking version 1 is the population that EternalBlue-style worms feed on.

### Passwords in cleartext

```
tcp[((tcp[12] & 0xf0) >> 2):4] = 0x55534552 or tcp[((tcp[12] & 0xf0) >> 2):4] = 0x50415353
```

Payloads that start with "USER" or "PASS": the login of FTP and POP3. Proof that a cleartext protocol is still in use, with the credentials in the capture.

## Local network attacks

### ARP replies

```
arp[6:2] == 2
```

Operation 2. Replies nobody asked for, or two MAC addresses answering for one IP, are ARP spoofing.

### Gratuitous ARP

```
arp[14:4] == arp[24:4]
```

Sender and target IP are the same: a host announcing itself. Normal at boot and on failover. Repeated for the gateway address, it is someone taking the gateway over.

### DHCP answers from the wrong server

```
udp src port 67 and udp dst port 68 and not src host 192.0.2.1
```

Put your DHCP server in place of 192.0.2.1. Any other machine answering is a rogue server, handing out its own gateway and DNS.

### IPv6 router advertisements

```
icmp6 and ip6[40] == 134
```

ICMPv6 type 134. Hosts believe whoever sends one, even on a network that never deployed IPv6, which makes a forged one a quiet way to become the default route and the DNS server.

### LLMNR and NetBIOS name answers

```
(udp src port 5355 or udp src port 137) and udp[10] & 0x80 != 0
```

Both protocols reuse the DNS header, so the same QR bit marks an answer. A machine that answers for every name is running a poisoner such as Responder to collect password hashes.

### Double VLAN tags

```
vlan and vlan
```

A frame tagged twice. Legitimate on provider links (QinQ), and the mechanism of VLAN hopping on an access network. Each `vlan` moves every later offset by four bytes, so it has to come first.

## Reflection and amplification

### NTP monlist requests

```
udp dst port 123 and udp[8] & 0x07 == 7 and udp[11] == 42
```

NTP mode 7 with request code 42 asks a server for its last 600 clients: a few bytes in, kilobytes out, sent to whatever source address was forged.

### Replies from amplifier ports

```
udp src port 11211 or udp src port 1900 or udp src port 19
```

Memcached, SSDP and chargen. Arriving from the Internet, these are a reflected flood aimed at you. Leaving your network, they are your own servers being used as the reflector.

## IPv6

`tcp[...]`, `udp[...]` and `icmp[...]` only look inside IPv4. For IPv6 count from the start of the IPv6 header instead: it is always 40 bytes, so without extension headers TCP starts at `ip6[40]` and its flags are `ip6[53]`.

### Extension headers

```
ip6[6] == 0 or ip6[6] == 43 or ip6[6] == 44 or ip6[6] == 60
```

Next header is hop-by-hop, routing, fragment or destination options. They are rare in practice, and they push the real payload to where simple filters and some firewalls no longer find it.

### Routing header type 0

```
ip6[6] == 43 and ip6[42] == 0
```

Source routing for IPv6, deprecated by RFC 5095 because it lets a packet bounce between two routers. Nothing legitimate sends it.

### Connection attempts over IPv6

```
ip6[6] == 6 and ip6[53] & 0x12 == 0x02
```

The IPv6 twin of the first filter in this list: SYN without ACK, read at a fixed offset. It misses packets that carry extension headers.

<!-- catalog:end -->

## Check

```sh
python3 filters.py            # every filter against its packets
python3 filters.py --readme   # regenerate the catalog above from filters.py
```

Needs `python3` and `tcpdump`, nothing else, and no root: the packets are built in the script and read from files. Last run against tcpdump 4.99 with libpcap 1.10. `filters.py` is the single source: the catalog in this README is generated from it, and the check fails if the two drift apart.

## Versions

Every version is a release whose tag names one commit. In this repository a tag cannot be moved or deleted, and the files of a release cannot be replaced, by anyone, the owner included. Only the text of the release notes can still be edited. So the commit hash is the version: ask for that hash and you get exactly these files, or an error.

| Version | Date | Commit |
| --- | --- | --- |
| v1.0.0 | 2026-12-23 | `9107cbf1db17058b245c6cf966ad87893dd0cc2b` |

A version is added to this table in the commit after its release, because a commit cannot contain its own hash.

### Get exactly one version

```sh
git clone https://github.com/sbabicz-labs/bpf-filters-for-defenders
cd bpf-filters-for-defenders
git checkout --detach 9107cbf1db17058b245c6cf966ad87893dd0cc2b   # v1.0.0
python3 filters.py                                                  # proves the filters of this version on your tcpdump
```

To cite a filter in a runbook or a report, link to the catalog at that commit. The link never changes:

```
https://github.com/sbabicz-labs/bpf-filters-for-defenders/blob/9107cbf1db17058b245c6cf966ad87893dd0cc2b/README.md
```

### Check a version

```sh
git ls-remote https://github.com/sbabicz-labs/bpf-filters-for-defenders v1.0.0   # prints the commit the tag names: compare it with the table
gh release verify v1.0.0 -R sbabicz-labs/bpf-filters-for-defenders   # checks GitHub's signed record of that release
git rev-parse HEAD   # inside a clone: the commit you are on
```

## Contributing

Not accepted. You are welcome to fork it under the license.

## License

MIT
