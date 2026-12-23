#!/usr/bin/env python3
"""The filter catalog, and the proof that every filter in it does what it says.

    python3 filters.py            run each filter against packets that must and must not match
    python3 filters.py --readme   rewrite the catalog section of README.md

Needs python3 and tcpdump. No root: the packets are built here and read from files.
"""
import ipaddress
import os
import struct
import subprocess
import sys
import tempfile

# ---------- packet builders: just enough bytes for a filter to look at ----------

MAC_A, MAC_B = bytes.fromhex('020000000001'), bytes.fromhex('020000000002')
addr = lambda text: ipaddress.ip_address(text).packed


def eth(payload, ethertype=0x0800, vlans=()):
    tags = b''.join(struct.pack('!HH', 0x8100, vlan) for vlan in vlans)
    return MAC_B + MAC_A + tags + struct.pack('!H', ethertype) + payload


def ip4(payload, proto, src='10.0.0.5', dst='192.0.2.10', ttl=64, ipflags=2, frag=0, options=b''):
    """ipflags: 4 reserved, 2 don't fragment, 1 more fragments. frag: offset in 8-byte units."""
    ihl = 5 + len(options) // 4
    return struct.pack('!BBHHHBBH4s4s', 0x40 | ihl, 0, ihl * 4 + len(payload), 1, ipflags << 13 | frag,
                       ttl, proto, 0, addr(src), addr(dst)) + options + payload


def ip6(payload, nxt):
    return struct.pack('!IHBB16s16s', 0x60000000, len(payload), nxt, 64, addr('2001:db8::5'), addr('2001:db8::10')) + payload


def tcp(flags='PA', payload=b'', sport=40000, dport=80):
    bits = sum({'F': 1, 'S': 2, 'R': 4, 'P': 8, 'A': 16, 'U': 32}[flag] for flag in flags)
    return struct.pack('!HHIIBBHHH', sport, dport, 1, 1, 5 << 4, bits, 65535, 0, 0) + payload


def udp(payload=b'', sport=40000, dport=53):
    return struct.pack('!HHHH', sport, dport, 8 + len(payload), 0) + payload


def icmp(kind, code=0, payload=b''):
    return struct.pack('!BBHI', kind, code, 0, 0) + payload


def dns(response=0, rcode=0, truncated=0, name='example.com', pad=0):
    question = b''.join(bytes([len(label)]) + label.encode() for label in name.split('.')) + b'\0' + struct.pack('!HH', 1, 1)
    return struct.pack('!HHHHHH', 0x1234, response << 15 | truncated << 9 | 0x0100 | rcode, 1, 0, 0, 0) + question + bytes(pad)


def arp(op, sender, target):
    return eth(struct.pack('!HHBBH6s4s6s4s', 1, 0x0800, 6, 4, op, MAC_A, addr(sender), bytes(6), addr(target)), 0x0806)


def hello(version=0x0303, kind=1):
    """A TLS handshake record. kind 1 is a ClientHello, 2 a ServerHello."""
    body = struct.pack('!H', version) + bytes(40)
    return b'\x16\x03\x01' + struct.pack('!H', len(body) + 4) + bytes([kind]) + struct.pack('!I', len(body))[1:] + body


def T(flags='PA', payload=b'', sport=40000, dport=80, **ip):     # an IPv4 TCP frame
    return eth(ip4(tcp(flags, payload, sport, dport), 6, **ip))


def U(payload=b'', sport=40000, dport=53, **ip):                # an IPv4 UDP frame
    return eth(ip4(udp(payload, sport, dport), 17, **ip))


def I(kind, code=0, payload=b'', **ip):                         # an IPv4 ICMP frame
    return eth(ip4(icmp(kind, code, payload), 1, **ip))


def V6(payload, nxt):                                           # an IPv6 frame
    return eth(ip6(payload, nxt), 0x86dd)


# ---------- the catalog ----------

DATA = '((tcp[12] & 0xf0) >> 2)'                                            # where the TCP payload starts
DATA_LEN = 'ip[2:2] - ((ip[0] & 0x0f) << 2) - ((tcp[12] & 0xf0) >> 2)'      # how long it is
GET, POST, SSH = '0x47455420', '0x504f5354', '0x5353482d'                   # "GET ", "POST", "SSH-"
CLIENT_HELLO = f'tcp[{DATA}] = 0x16 and tcp[{DATA} + 5] = 0x01'

RDP = b'\x03\x00\x00\x13\x0e\xe0' + bytes(13)
RA = struct.pack('!BBH', 134, 0, 0) + bytes(12)
NS = struct.pack('!BBH', 135, 0, 0) + bytes(20)
routing = lambda kind: bytes([6, 0, kind, 0]) + bytes(4) + tcp('S')

# Each filter: title, expression, what it is for, frames that must match, frames that must not.
CATALOG = [
    ('Scans and broken flag combinations',
     'TCP flags are byte 13 of the TCP header. `tcp[tcpflags]` is that byte.', [
        ('Connection attempts',
         'tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn',
         'SYN without ACK: the first packet of every TCP connection. Count them per source to see a scan, '
         'or per destination to see what a host is trying to reach.',
         [T('S')], [T('SA'), T('A'), T('PA', b'x')]),
        ('Accepted connections',
         'tcp[tcpflags] & (tcp-syn|tcp-ack) == (tcp-syn|tcp-ack)',
         'SYN-ACK: the answer of an open port. Captured on the way out of your network, it is an inventory of '
         'the services you expose.',
         [T('SA')], [T('S'), T('A')]),
        ('NULL scan',
         'tcp[tcpflags] == 0',
         'No flags at all. A healthy stack never sends this. Scanners do, because many stacks answer it with '
         'a reset on closed ports and with silence on open ones (`nmap -sN`).',
         [T('')], [T('S'), T('A')]),
        ('FIN scan',
         'tcp[tcpflags] == tcp-fin',
         'A FIN on its own, without ACK, so it belongs to no connection. The same trick as the NULL scan (`nmap -sF`).',
         [T('F')], [T('FA'), T('S')]),
        ('Xmas scan',
         'tcp[tcpflags] & (tcp-fin|tcp-push|tcp-urg) == (tcp-fin|tcp-push|tcp-urg)',
         'FIN, PSH and URG lit together (`nmap -sX`).',
         [T('FPU')], [T('FPA'), T('PA')]),
        ('SYN and FIN together',
         'tcp[tcpflags] & (tcp-syn|tcp-fin) == (tcp-syn|tcp-fin)',
         'Opening and closing in one segment is never legitimate. It is used to fingerprint operating systems '
         'and to slip past filters that only test the SYN bit.',
         [T('SF'), T('SFA')], [T('S'), T('FA')]),
        ('Resets',
         'tcp[tcpflags] & tcp-rst != 0',
         'Refused connections, the fallout of a scan, or resets injected by a middlebox. A burst from one host '
         'usually means it is being scanned.',
         [T('R'), T('RA')], [T('A'), T('S')]),
        ('SYN carrying data',
         f'tcp[tcpflags] & tcp-syn != 0 and {DATA_LEN} > 0',
         'Legitimate only with TCP Fast Open. Otherwise it is an evasion attempt or a covert channel. The '
         'arithmetic is the total IP length minus both header lengths.',
         [T('S', b'hidden')], [T('S'), T('PA', b'data')]),
    ]),

    ('IP header oddities', '', [
        ('IP options present',
         'ip[0] & 0x0f > 5',
         'A header longer than five words. Options such as source routing and record route are almost extinct, '
         'so every hit deserves a look.',
         [T(options=b'\x01\x01\x01\x00')], [T()]),
        ('Fragments',
         'ip[6:2] & 0x3fff != 0',
         'The more-fragments flag is set or the offset is not zero. Fragmentation is rare on modern networks and '
         'is a classic way to split a signature across packets.',
         [T(ipflags=1), T(ipflags=0, frag=185)], [T(), T(ipflags=0)]),
        ('Reserved flag set',
         'ip[6] & 0x80 != 0',
         'The bit that must be zero (the "evil bit" of RFC 3514). Only a crafted packet has it.',
         [T(ipflags=4)], [T(), T(ipflags=1)]),
        ('Low TTL',
         'ip[8] < 5',
         'Packets about to expire: traceroute, or probes that work out which hop is the firewall.',
         [T(ttl=1), I(8, ttl=3)], [T(), T(ttl=5)]),
        ('Source equals destination',
         'ip[12:4] == ip[16:4]',
         'The "land" packet. Spoofed by definition.',
         [T('S', src='192.0.2.10')], [T('S')]),
        ('Impossible source address',
         'ip[12] >= 224 or ip[12] == 127',
         'Multicast, broadcast or loopback as the sender. Spoofed, or badly broken.',
         [T(src='224.0.0.9'), T(src='255.255.255.255'), T(src='127.0.0.1')], [T(), T(src='198.51.100.7')]),
        ('Neither TCP, UDP nor ICMP',
         'ip and not tcp and not udp and not icmp',
         'Everything else that rides on IPv4: GRE, ESP, IP-in-IP, SCTP, IGMP. The list is short on most '
         'networks, so a newcomer stands out.',
         [eth(ip4(bytes(8), 47)), eth(ip4(bytes(8), 50))], [T(), U(), I(8), V6(tcp(), 6)]),
    ]),

    ('Tunnels', '', [
        ('GRE, IP-in-IP and 6in4',
         'ip proto 47 or ip proto 4 or ip proto 41',
         'A packet wrapped in another packet passes every control that only reads the outer header.',
         [eth(ip4(bytes(8), 47)), eth(ip4(bytes(20), 4)), eth(ip4(bytes(40), 41))], [T(), U()]),
        ('Teredo',
         'udp port 3544',
         'IPv6 tunnelled through NAT over UDP. It reaches IPv6 hosts from a network that only polices IPv4.',
         [U(dport=3544), U(sport=3544, dport=40001)], [U()]),
    ]),

    ('ICMP', '', [
        ('Oversized ping',
         '(icmp[icmptype] == icmp-echo or icmp[icmptype] == icmp-echoreply) and ip[2:2] > 128',
         'A normal ping is 60 to 84 bytes. A bigger one carries something: an MTU test, or a tunnel such as '
         'ptunnel or icmpsh.',
         [I(8, payload=bytes(200)), I(0, payload=bytes(200))], [I(8, payload=bytes(56)), I(3, 3, bytes(200))]),
        ('ICMP that is not ping',
         'icmp and icmp[icmptype] != icmp-echo and icmp[icmptype] != icmp-echoreply',
         'Errors and control messages: unreachable, redirect, time exceeded.',
         [I(3, 1), I(11)], [I(8), I(0), T()]),
        ('Redirects',
         'icmp[icmptype] == icmp-redirect',
         'Tells a host to use another gateway. Real ones are rare. Forged ones route a victim through the attacker.',
         [I(5, 1)], [I(8), I(3, 1)]),
        ('Port unreachable',
         'icmp[icmptype] == icmp-unreach and icmp[icmpcode] == 3',
         'What a closed UDP port answers. A stream of these towards one host is the echo of a UDP scan it is running.',
         [I(3, 3)], [I(3, 1), I(8)]),
        ('Timestamp and netmask requests',
         'icmp[icmptype] == icmp-tstamp or icmp[icmptype] == icmp-maskreq',
         'Old reconnaissance probes (`nmap -PP`, `nmap -PM`). Nothing modern needs them.',
         [I(13), I(17)], [I(8), I(14)]),
    ]),

    ('DNS over UDP',
     'The DNS header starts right after the 8-byte UDP header, so its two flag bytes are `udp[10]` and `udp[11]`.', [
        ('Queries only',
         'udp dst port 53 and udp[10] & 0x80 == 0',
         'The QR bit is clear. Half the volume of plain `port 53`, and all of what your hosts ask for.',
         [U(dns())], [U(dns(response=1)), U(dns(response=1), sport=53, dport=40000)]),
        ('NXDOMAIN answers',
         'udp src port 53 and udp[11] & 0x0f == 3',
         'Response code 3, no such name. A host that collects many of these is guessing names: a domain '
         'generation algorithm, or someone enumerating your zone.',
         [U(dns(response=1, rcode=3), sport=53, dport=40000)], [U(dns(response=1), sport=53, dport=40000), U(dns())]),
        ('Answers larger than 512 bytes',
         'udp src port 53 and udp[4:2] > 520',
         'Classic DNS fits in 512 bytes. A larger answer is EDNS, DNSSEC, the payload of an amplification '
         'attack, or the download half of a tunnel.',
         [U(dns(response=1, pad=600), sport=53, dport=40000)], [U(dns(response=1), sport=53, dport=40000), U(dns(pad=600))]),
        ('Long queries',
         'udp dst port 53 and udp[4:2] > 120',
         'A heuristic. A query is the name plus about 30 bytes, so past 120 bytes the name is unusually long. '
         'That is what data smuggled out in subdomains looks like (iodine, dnscat2).',
         [U(dns(name='.'.join(['a' * 40] * 3) + '.example.com'))], [U(dns()), U(dns(response=1, pad=200), sport=53, dport=40000)]),
        ('Truncated answers',
         'udp src port 53 and udp[10] & 0x02 != 0',
         'The TC bit: the answer did not fit and the client will ask again over TCP. Normal in small numbers. '
         'In large numbers it goes with oversized records.',
         [U(dns(response=1, truncated=1), sport=53, dport=40000)], [U(dns(response=1), sport=53, dport=40000)]),
        ('Queries that bypass your resolver',
         'udp dst port 53 and not dst host 192.0.2.53',
         'Put your own resolver in place of 192.0.2.53. What remains are hosts with a hardcoded resolver: '
         'misconfiguration, or malware avoiding your DNS logs.',
         [U(dns(), dst='198.51.100.7')], [U(dns(), dst='192.0.2.53')]),
    ]),

    ('Protocols on the wrong port',
     'The TCP header has a variable length, stored in the high nibble of byte 12 as a count of 32-bit words. '
     '`((tcp[12] & 0xf0) >> 2)` turns it into bytes, which is the offset of the first payload byte. Every filter '
     'here reads the payload at that offset, so it follows the protocol wherever it runs.', [
        ('HTTP requests on any port',
         f'tcp[{DATA}:4] = {GET} or tcp[{DATA}:4] = {POST}',
         'The payload starts with "GET " or "POST". Cleartext HTTP, whatever the port.',
         [T(payload=b'GET / HTTP/1.1\r\n'), T(payload=b'POST /login HTTP/1.1\r\n', dport=8080)], [T(payload=hello()), T('A')]),
        ('HTTP requests away from port 80',
         f'(tcp[{DATA}:4] = {GET} or tcp[{DATA}:4] = {POST}) and not tcp port 80',
         'Web requests to odd ports: admin panels, development servers, and malware checking in.',
         [T(payload=b'GET /gate.php HTTP/1.1\r\n', dport=8081)], [T(payload=b'GET / HTTP/1.1\r\n'), T(payload=hello(), dport=8081)]),
        ('SSH away from port 22',
         f'tcp[{DATA}:4] = {SSH} and not tcp port 22',
         'Both ends of SSH open with a banner that starts "SSH-". On another port it is a relocated server or a tunnel out.',
         [T(payload=b'SSH-2.0-OpenSSH_9.6\r\n', dport=2222), T(payload=b'SSH-2.0-Go\r\n', dport=443)],
         [T(payload=b'SSH-2.0-OpenSSH_9.6\r\n', dport=22), T(payload=b'GET / HTTP/1.1\r\n', dport=2222)]),
        ('TLS ClientHello on any port',
         CLIENT_HELLO,
         'Record type 0x16 (handshake), and five bytes later handshake type 1. One packet per TLS connection: '
         'a cheap way to list who starts encrypted sessions, and where.',
         [T(payload=hello()), T(payload=hello(), dport=8443)], [T(payload=hello(kind=2)), T(payload=b'\x17\x03\x03\x00\x20' + bytes(32))]),
        ('TLS ClientHello from an old client',
         f'{CLIENT_HELLO} and tcp[{DATA} + 9:2] <= 0x0301',
         'The version the client asks for sits nine bytes into the payload. 0x0301 is TLS 1.0, anything lower is SSL. '
         'TLS 1.2 and 1.3 clients both send 0x0303.',
         [T(payload=hello(0x0301), dport=443), T(payload=hello(0x0300), dport=443)], [T(payload=hello(0x0303), dport=443)]),
        ('Cleartext HTTP or SSH on port 443',
         f'tcp port 443 and (tcp[{DATA}:4] = {GET} or tcp[{DATA}:4] = {POST} or tcp[{DATA}:4] = {SSH})',
         'Port 443 is open through most firewalls, so it is where other protocols hide.',
         [T(payload=b'GET / HTTP/1.1\r\n', dport=443), T(payload=b'SSH-2.0-OpenSSH_9.6\r\n', sport=443, dport=40000)],
         [T(payload=hello(), dport=443), T(payload=b'GET / HTTP/1.1\r\n', dport=80)]),
        ('RDP away from port 3389',
         f'tcp[{DATA}:2] = 0x0300 and tcp[{DATA} + 5] = 0xe0 and not tcp port 3389',
         'A TPKT header (03 00) followed by an X.224 connection request (0xe0): the first packet of a remote '
         'desktop session. On another port, somebody moved the service or is tunnelling it.',
         [T(payload=RDP, dport=443), T(payload=RDP, dport=33890)], [T(payload=RDP, dport=3389), T(payload=hello(), dport=443)]),
        ('SMB version 1',
         f'tcp port 445 and tcp[{DATA} + 4:4] = 0xff534d42',
         'After the 4-byte NetBIOS length comes the magic 0xff "SMB". SMB 2 and 3 use 0xfe. Anything still '
         'speaking version 1 is the population that EternalBlue-style worms feed on.',
         [T(payload=b'\x00\x00\x00\x23\xffSMB\x72' + bytes(30), dport=445)], [T(payload=b'\x00\x00\x00\x23\xfeSMB' + bytes(30), dport=445)]),
        ('Passwords in cleartext',
         f'tcp[{DATA}:4] = 0x55534552 or tcp[{DATA}:4] = 0x50415353',
         'Payloads that start with "USER" or "PASS": the login of FTP and POP3. Proof that a cleartext '
         'protocol is still in use, with the credentials in the capture.',
         [T(payload=b'USER backup\r\n', dport=21), T(payload=b'PASS hunter2\r\n', dport=110)], [T(payload=b'QUIT\r\n', dport=21)]),
    ]),

    ('Local network attacks', '', [
        ('ARP replies',
         'arp[6:2] == 2',
         'Operation 2. Replies nobody asked for, or two MAC addresses answering for one IP, are ARP spoofing.',
         [arp(2, '10.0.0.1', '10.0.0.5')], [arp(1, '10.0.0.5', '10.0.0.1')]),
        ('Gratuitous ARP',
         'arp[14:4] == arp[24:4]',
         'Sender and target IP are the same: a host announcing itself. Normal at boot and on failover. '
         'Repeated for the gateway address, it is someone taking the gateway over.',
         [arp(1, '10.0.0.1', '10.0.0.1'), arp(2, '10.0.0.1', '10.0.0.1')], [arp(1, '10.0.0.5', '10.0.0.1')]),
        ('DHCP answers from the wrong server',
         'udp src port 67 and udp dst port 68 and not src host 192.0.2.1',
         'Put your DHCP server in place of 192.0.2.1. Any other machine answering is a rogue server, handing '
         'out its own gateway and DNS.',
         [U(bytes(240), sport=67, dport=68, src='10.0.0.66')], [U(bytes(240), sport=67, dport=68, src='192.0.2.1'), U(bytes(240), sport=68, dport=67)]),
        ('IPv6 router advertisements',
         'icmp6 and ip6[40] == 134',
         'ICMPv6 type 134. Hosts believe whoever sends one, even on a network that never deployed IPv6, which '
         'makes a forged one a quiet way to become the default route and the DNS server.',
         [V6(RA, 58)], [V6(NS, 58), V6(tcp(), 6)]),
        ('LLMNR and NetBIOS name answers',
         '(udp src port 5355 or udp src port 137) and udp[10] & 0x80 != 0',
         'Both protocols reuse the DNS header, so the same QR bit marks an answer. A machine that answers for '
         'every name is running a poisoner such as Responder to collect password hashes.',
         [U(dns(response=1), sport=5355, dport=40000), U(dns(response=1), sport=137, dport=137)],
         [U(dns(), sport=40000, dport=5355), U(dns(response=1), sport=53, dport=40000)]),
        ('Double VLAN tags',
         'vlan and vlan',
         'A frame tagged twice. Legitimate on provider links (QinQ), and the mechanism of VLAN hopping on an '
         'access network. Each `vlan` moves every later offset by four bytes, so it has to come first.',
         [eth(ip4(tcp(), 6), vlans=(1, 200))], [eth(ip4(tcp(), 6), vlans=(200,)), T()]),
    ]),

    ('Reflection and amplification', '', [
        ('NTP monlist requests',
         'udp dst port 123 and udp[8] & 0x07 == 7 and udp[11] == 42',
         'NTP mode 7 with request code 42 asks a server for its last 600 clients: a few bytes in, kilobytes '
         'out, sent to whatever source address was forged.',
         [U(b'\x17\x00\x03\x2a' + bytes(4), dport=123)], [U(b'\x23' + bytes(47), dport=123)]),
        ('Replies from amplifier ports',
         'udp src port 11211 or udp src port 1900 or udp src port 19',
         'Memcached, SSDP and chargen. Arriving from the Internet, these are a reflected flood aimed at you. '
         'Leaving your network, they are your own servers being used as the reflector.',
         [U(bytes(1400), sport=11211, dport=40000), U(bytes(300), sport=1900, dport=40000)], [U(bytes(20), sport=40000, dport=11211), U(dns())]),
    ]),

    ('IPv6',
     '`tcp[...]`, `udp[...]` and `icmp[...]` only look inside IPv4. For IPv6 count from the start of the IPv6 '
     'header instead: it is always 40 bytes, so without extension headers TCP starts at `ip6[40]` and its flags '
     'are `ip6[53]`.', [
        ('Extension headers',
         'ip6[6] == 0 or ip6[6] == 43 or ip6[6] == 44 or ip6[6] == 60',
         'Next header is hop-by-hop, routing, fragment or destination options. They are rare in practice, and '
         'they push the real payload to where simple filters and some firewalls no longer find it.',
         [V6(routing(4), 43), V6(bytes(8) + tcp('S'), 44)], [V6(tcp('S'), 6), T('S')]),
        ('Routing header type 0',
         'ip6[6] == 43 and ip6[42] == 0',
         'Source routing for IPv6, deprecated by RFC 5095 because it lets a packet bounce between two routers. '
         'Nothing legitimate sends it.',
         [V6(routing(0), 43)], [V6(routing(4), 43), V6(tcp('S'), 6)]),
        ('Connection attempts over IPv6',
         'ip6[6] == 6 and ip6[53] & 0x12 == 0x02',
         'The IPv6 twin of the first filter in this list: SYN without ACK, read at a fixed offset. It misses '
         'packets that carry extension headers.',
         [V6(tcp('S'), 6)], [V6(tcp('SA'), 6), V6(tcp('A'), 6), T('S')]),
    ]),
]

# ---------- check and render ----------

START, END = '<!-- catalog:start -->', '<!-- catalog:end -->'
README = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'README.md')


def matches(expression, frame, directory):
    """Does tcpdump, given this filter, print this one frame?"""
    path = os.path.join(directory, 'frame.pcap')
    with open(path, 'wb') as f:
        f.write(struct.pack('<IHHiIII', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))      # pcap header, link type Ethernet
        f.write(struct.pack('<IIII', 0, 0, len(frame), len(frame)) + frame)
    run = subprocess.run(['tcpdump', '-nn', '-q', '-r', path, expression], capture_output=True, text=True)
    if run.returncode:
        raise ValueError(run.stderr.strip().splitlines()[-1])
    return bool(run.stdout.strip())


def render():
    out = []
    for section, intro, filters in CATALOG:
        out.append(f'## {section}\n')
        if intro:
            out.append(intro + '\n')
        for title, expression, why, _, _ in filters:
            out.append(f'### {title}\n\n```\n{expression}\n```\n\n{why}\n')
    return '\n'.join(out)


def catalog_in_readme():
    text = open(README, encoding='utf-8').read()
    return text.split(START)[1].split(END)[0].strip()


def check():
    failures, filters, frames = [], 0, 0
    with tempfile.TemporaryDirectory() as directory:
        for section, _, entries in CATALOG:
            for title, expression, _, yes, no in entries:
                filters += 1
                assert yes and no, f'{title}: needs a frame that matches and one that does not'
                try:
                    for want, group in ((True, yes), (False, no)):
                        for number, frame in enumerate(group, 1):
                            frames += 1
                            if matches(expression, frame, directory) != want:
                                failures.append(f'{title}: frame {number} that should {"match" if want else "not match"} did the opposite')
                except ValueError as error:
                    failures.append(f'{title}: does not compile: {error}')
    if catalog_in_readme() != render().strip():
        failures.append('README.md is out of date: run python3 filters.py --readme')
    for failure in failures:
        print('FAIL', failure)
    print(f'{"FAILED" if failures else "ok"}: {filters} filters, {frames} packets')
    return 1 if failures else 0


if __name__ == '__main__':
    if sys.argv[1:] == ['--readme']:
        text = open(README, encoding='utf-8').read()
        head, tail = text.split(START)[0], text.split(END)[1]
        open(README, 'w', encoding='utf-8').write(f'{head}{START}\n\n{render()}\n{END}{tail}')
    else:
        sys.exit(check())
