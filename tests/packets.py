# SPDX-License-Identifier: GPL-2.0-only
"""Run inside the middle namespace created by netns.sh."""
import os
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from struct import pack, unpack

IP, IP6, MPLS = 0x800, 0x86DD, 0x8847
MODE = Path("/proc/sys/net/mpls/conf/v1/icmp")


def ip_cmd(*args):
    return subprocess.check_output(["ip", *map(str, args)], text=True)


def multipath(incoming, *paths):
    args = []
    for outgoing, weight in paths:
        args.extend(["nexthop", "as", outgoing, "via", "inet", "10.0.2.2",
                     "dev", "v2", "weight", weight])
    ip_cmd("-f", "mpls", "route", "replace", incoming, *args)


def route_weights(incoming):
    # iproute2 hides weights in AF_MPLS text and JSON. Read the saved RTM_NEWROUTE.
    dump = subprocess.check_output(["ip", "-f", "mpls", "route", "save", str(incoming)])
    assert len(dump) == 4 + unpack("=I", dump[4:8])[0]
    data = dump[32:]  # magic, nlmsghdr, rtmsg
    weights = []
    while data:
        size, kind = unpack("=HH", data[:4])
        assert 4 <= size <= len(data)
        if kind == 9:  # RTA_MULTIPATH
            hops = data[4:size]
            while hops:
                length, _, encoded = unpack("=HBB", hops[:4])
                assert 8 <= length <= len(hops)
                weights.append(encoded + 1)
                hops = hops[(length + 3) & ~3:]
        data = data[(size + 3) & ~3:]
    return weights


def label_stats():
    lines = Path("/proc/net/mpls_labels").read_text().splitlines()
    names = lines[0].split()
    rows = {}
    for line in lines[1:]:
        row = dict(zip(names, map(int, line.split()), strict=True))
        rows[row.pop("label")] = row
    assert len(rows) == len(lines) - 1
    return rows


def ns_socket(ns, *args):
    with open("/proc/self/ns/net", "rb") as original, open("/run/netns/" + ns, "rb") as target:
        os.setns(target.fileno(), os.CLONE_NEWNET)
        try:
            return socket.socket(*args)
        finally:
            os.setns(original.fileno(), os.CLONE_NEWNET)


a, b = (ns_socket(ns, socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
        for ns in sys.argv[1:3])
a.bind(("v1", 3))
b.bind(("v2", 3))


def send(data):
    a.sendto(data, ("v1", MPLS, 0, 0, bytes.fromhex("020000000102")))


def receive(sock, protocol, timeout=2):
    protocols = (protocol,) if isinstance(protocol, int) else protocol
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        sock.settimeout(max(end - time.monotonic(), 0.001))
        try:
            data, addr = sock.recvfrom(2048)
        except TimeoutError:
            break
        if addr[2] == socket.PACKET_HOST and addr[1] in protocols:
            return data
    if timeout >= 1:
        raise AssertionError(f"no packet on {sock.getsockname()[0]} for {protocols}")


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(unpack(f"!{len(data) // 2}H", data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return total ^ 0xFFFF


def label(value, ttl, bottom=True, tc=0):
    return pack("!I", value << 12 | tc << 9 | bottom << 8 | ttl)


def ipv4(size=44, flags=0x4000, proto=253, src="10.0.1.1", dst="198.51.100.10", options=b"", tos=0):
    header = pack("!BBHHHBBH4s4s", 0x45 + len(options) // 4, tos, size, 123, flags, 41, proto, 0,
                  socket.inet_aton(src), socket.inet_aton(dst)) + options
    return header[:10] + pack("!H", checksum(header)) + header[12:] + bytes(
        i % 251 for i in range(size - len(header)))


def ipv6(size=72, proto=253, src="2001:db8:1::1", tos=0, flow=0):
    return (pack("!IHBB", 6 << 28 | tos << 20 | flow, size - 40, proto, 41) +
            socket.inet_pton(socket.AF_INET6, src) +
            socket.inet_pton(socket.AF_INET6, "2001:db8:3::1") + bytes(size - 40))


def icmp_out_counts():
    rows = Path("/proc/net/snmp").read_text().splitlines()
    names, values = (row.split() for row in rows if row.startswith("Icmp:"))
    v4 = dict(zip(names, values))
    v6 = dict(row.split() for row in Path("/proc/net/snmp6").read_text().splitlines())
    return (int(v4["OutTimeExcds"]), int(v4["OutDestUnreachs"]),
            int(v6["Icmp6OutTimeExcds"]), int(v6["Icmp6OutPktTooBigs"]))


def error(stack, packet, mtu=0):
    send(stack + packet)
    raw = receive(a, IP6 if packet[0] >> 4 == 6 else IP)
    check_error(raw, stack, packet, mtu)


def check_error(raw, stack, packet, mtu):
    if packet[0] >> 4 == 6:
        msg = raw[40:]
        assert raw[6] == 58 and raw[24:40] == packet[8:24], raw[:48].hex()
        assert checksum(raw[8:40] + pack("!II", len(msg), 58) + msg) == 0
        assert msg[:2] == bytes([2 if mtu else 3, 0])
        if mtu:
            assert msg[4:8] == pack("!I", mtu)
            assert msg[8:] == packet[:1232]
            return
        length = msg[4] * 8
    else:
        msg = raw[20:]
        assert raw[9] == 1 and raw[16:20] == packet[12:16]
        assert checksum(raw[:20]) == checksum(msg) == 0
        assert msg[:2] == (bytes([3, 4]) if mtu else bytes([11, 0]))
        assert msg[6:8] == pack("!H", mtu)
        length = msg[5] * 4
    assert length >= 128 and msg[8:8 + length] == packet[:length].ljust(length, b"\0")
    ext = msg[8 + length:]
    assert ext[:2] == b"\x20\0" and checksum(ext) == 0
    assert ext[4:] == pack("!HBB", 4 + len(stack), 1, 1) + stack


def forward(stack, packet, protocol=MPLS):
    send(stack + packet)
    return receive(b, protocol)


def ecmp(packet, extra=b"", incoming=105):
    raw = forward(label(incoming, 9, not extra) + extra, packet)
    assert raw[4:] == extra + packet
    return unpack("!I", raw[:4])[0] >> 12


def ports(packet, sport, dport=443):
    offset = 20 if packet[0] >> 4 == 4 else 40
    return packet[:offset] + pack("!HH", sport, dport) + packet[offset + 4:]


# Capture the initial IP push on P before forwarding. Label 555 has no route.
with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(MPLS)) as ingress:
    ingress.bind(("v1", MPLS))
    for af, dest, gateway, level, option in (
            (socket.AF_INET, "198.51.100.67", "10.0.1.2", socket.IPPROTO_IP, socket.IP_TTL),
            (socket.AF_INET6, "2001:db8:3::67", "2001:db8:1::2", socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS)):
        ip_cmd("-n", sys.argv[1], "route", "add", dest, "encap", "mpls", "555/7/12345",
               "via", gateway, "dev", "v1")
        with ns_socket(sys.argv[1], af, socket.SOCK_DGRAM) as udp:
            udp.setsockopt(level, option, 43)
            udp.sendto(b"mpls-eli", (dest, 39001))
        raw = receive(ingress, MPLS)
        assert raw[:12] == label(555, 43, False) + label(7, 43, False) + label(12345, 0)
        assert raw.endswith(b"mpls-eli")
print("IPv4 and IPv6 IP tunnel entropy label TTL passed")


expired = label(100, 1, tc=3)
assert MODE.read_text().strip() == "0"
send(expired + ipv4())
send(label(100, 5) + ipv4(1400, flags=0))
send(label(100, 5) + ipv6(1400))
assert receive(a, (IP, IP6), 0.15) is None and receive(b, MPLS, 0.15) is None
MODE.write_text("1")
MODE.with_name("input").write_text("0")
send(expired + ipv4())
assert receive(a, IP, 0.15) is None
MODE.with_name("input").write_text("1")
for packet in (ipv4(), ipv6()):
    error(expired, packet)
    error(label(100, 0, False, 5) + label(333, 94, tc=1), packet)
    assert forward(label(100, 2, tc=6), packet) == label(200, 1, tc=6) + packet

inner = label(333, 64, tc=3)
assert forward(label(101, 5, False) + inner, ipv4()) == label(333, 4, tc=3) + ipv4()
assert forward(label(103, 5, False) + inner, ipv4()) == inner + ipv4()
assert forward(label(101, 5), ipv4(), IP)[8] == 4
assert forward(label(103, 5), ipv4(), IP)[8] == 41
assert forward(label(103, 5), ipv6(), IP6)[7] == 41
assert forward(label(101, 5), ipv6(), IP6)[7] == 4
assert forward(label(2, 5, False) + label(100, 22), ipv4()) == label(200, 4) + ipv4()
assert forward(label(104, 5, False) + label(100, 22), ipv4()) == label(200, 4) + ipv4()
assert forward(label(0, 5, False) + label(100, 22), ipv6()) == label(200, 4) + ipv6()
entropy = label(7, 6, False) + label(12345, 0)
assert forward(label(106, 7), ipv4()) == label(206, 6, False) + entropy + ipv4()
assert forward(label(101, 5, False) + entropy, ipv4(), IP)[8] == 4
error(label(101, 1, False) + entropy, ipv6())
assert forward(label(101, 5, False) + entropy, ipv4(1396), IP)[8] == 4
error(label(101, 5, False) + entropy, ipv4(1397), 1396)
entropy = label(7, 6, False) + label(12345, 0, False)
assert forward(label(101, 5, False) + entropy + inner, ipv4()) == label(333, 4, tc=3) + ipv4()
print("Time Exceeded, RFC 4950, TC, uniform and short-pipe TTL passed")

accept_eli = MODE.with_name("accept_eli")
exposed = label(7, 9, False) + label(12345, 0, False) + label(100, 44)
assert accept_eli.read_text().strip() == "0"
send(exposed + ipv4())
assert receive(b, MPLS, 0.15) is None
accept_eli.write_text("1")
for pkt in (ipv4(), ipv6()):
    assert forward(exposed, pkt) == label(200, 8) + pkt
    error(label(7, 1, False) + label(12345, 0), pkt)
send(label(7, 1) + ipv4())
send(label(7, 8, False) + label(3, 0, False) + label(100, 44) + ipv4())
assert receive(a, IP, 0.1) is None and receive(b, MPLS, 0.1) is None
accept_eli.write_text("0")
print("Opt-in exposed ELI termination and malformed pair rejection passed")

tc_map = MODE.with_name("tc_map")
dscp_to_tc = MODE.with_name("dscp_to_tc")
tc_to_dscp = MODE.with_name("tc_to_dscp")
use_dscp = MODE.with_name("use_dscp")
assert tc_map.read_text().split() == list("01234567")
for tc in range(8):
    assert forward(label(100, 8, tc=tc), ipv4()) == label(200, 7, tc=tc) + ipv4()
assert tc_to_dscp.read_text().split() == ["-1"] * 8
tc_map.write_text("4 4 4 4 4 4 4 4")
assert forward(label(100, 8, tc=6), ipv4()) == label(200, 7, tc=4) + ipv4()
use_dscp.write_text("1")
for packet in (ipv4(tos=187), ipv6(tos=187)):
    raw = forward(label(102, 8, False) + inner, packet)
    assert raw == label(201, 7, False, 5) + label(202, 7, False, 5) + inner + packet
mapping = dscp_to_tc.read_text().split()
assert len(mapping) == 64
mapping[46] = "6"
dscp_to_tc.write_text(" ".join(mapping))
assert forward(label(100, 8), ipv6(tos=185))[:4] == label(200, 7, tc=6)
assert forward(label(100, 8), bytes(64))[:4] == label(200, 7, tc=4)
tc_to_dscp.write_text("-1 -1 -1 -1 -1 46 -1 -1")
out4 = forward(label(101, 8, tc=5), ipv4(tos=3), IP)
out6 = forward(label(101, 8, tc=5), ipv6(tos=2, flow=0xabcde), IP6)
assert out4[1] == 187 and checksum(out4[:20]) == 0
assert out6[:4] == ipv6(tos=186, flow=0xabcde)[:4]
for knob, value in ((tc_map, "8"), (tc_to_dscp, "64"), (dscp_to_tc, "-1"),
                    (use_dscp, "2"), (MODE.with_name("multipath_hash_policy"), "3")):
    try:
        knob.write_text(value)
    except OSError:
        continue
    raise AssertionError(f"invalid setting accepted {knob}={value}")
use_dscp.write_text("0")
tc_to_dscp.write_text(" ".join(["-1"] * 8))
tc_map.write_text("0 1 2 3 4 5 6 7")
print("TC rewrite, DSCP import/export, ECN preservation and bounds passed")

ecn = MODE.with_name("ecn")
assert ecn.read_text().strip() == "0"
ecn.write_text("1")
tc_map.write_text("6 6 6 6 6 6 6 6")
marked = label(101, 7, tc=3)
for state in (1, 2, 3):
    out4 = forward(marked, ipv4(tos=40 | state), IP)
    out6 = forward(marked, ipv6(tos=40 | state), IP6)
    assert out4[1] == 43 and checksum(out4[:20]) == 0
    assert out6[:4] == ipv6(tos=43)[:4]
for pkt in (ipv4(), ipv6()):
    send(marked + pkt)
assert receive(b, (IP, IP6), 0.15) is None
assert forward(label(101, 9, tc=2), ipv4(tos=1), IP)[1] == 1
assert forward(label(101, 9, False, 3) + label(333, 4, tc=4), ipv4())[:4] == label(333, 8, tc=5)
assert forward(label(101, 9, False, 2) + label(333, 4, tc=5), ipv4())[:4] == label(333, 8, tc=5)
assert forward(label(100, 9, tc=3), ipv4())[:4] == label(200, 8, tc=7)
MODE.write_text("2")
marked_stack = label(100, 1, False, 3) + label(333, 4, tc=5)
clear = forward(marked_stack, ipv4(tos=2))
assert clear[:8] == label(200, 64, False, 6) + label(333, 64, tc=4)
check_error(clear[8:], marked_stack, ipv4(tos=2), 0)
MODE.write_text("1")
tc_map.write_text("0 1 2 3 4 5 6 7")
ecn.write_text("0")
print("RFC 5129 CM propagation, Not-ECT drops and fresh ICMP markings passed")

policy = MODE.with_name("multipath_label_only")
assert policy.read_text().strip() == "0"
flows = [ipv4(dst=f"198.51.100.{i}") for i in range(1, 17)]
assert {ecmp(pkt) for pkt in flows} == {210, 211}
policy.write_text("1")
assert len({ecmp(pkt) for pkt in flows + [ipv6()]}) == 1
# BOS on the first label must not skip hashing that label.
for incoming in range(120, 136):
    multipath(incoming, (210, 1), (211, 1))
assert {ecmp(ipv4(), incoming=i) for i in range(120, 136)} == {210, 211}
deep = label(300, 60, False) * 3 + label(7, 60, False)
assert {ecmp(ipv4(), deep + label(el, 0)) for el in range(32, 48)} == {210, 211}
policy.write_text("0")
print("ECMP payload compatibility, label-only hashing and deep entropy labels passed")

hash_policy = MODE.with_name("multipath_hash_policy")
assert hash_policy.read_text().strip() == "0"
ports4 = [ports(ipv4(proto=17), n) for n in range(10000, 10064)]
assert len(set(map(ecmp, ports4))) == 1
auto_el = MODE.with_name("auto_entropy")
auto_el.write_text("1")


def entropy_value(packet):
    frame = forward(label(106, 9, tc=4), packet)
    assert frame[:8] == label(206, 8, False, 4) + label(7, 8, False, 4)
    value = unpack("!I", frame[8:12])[0] >> 12
    assert 16 <= value < 2**20 and frame[8:] == label(value, 0, tc=4) + packet
    return value


assert entropy_value(ports4[0]) == entropy_value(ports4[0])
assert len({entropy_value(p) for p in ports4}) > 56
assert forward(label(100, 8), ports4[0]) == label(200, 7) + ports4[0]
policy.write_text("1")
assert len({entropy_value(p) for p in ports4}) == 1
policy.write_text("0")
auto_el.write_text("0")
print("Provisioned entropy generation, TTL and label-only override passed")

hash_policy.write_text("1")
for header in (ipv4(proto=6), ipv4(proto=17), ipv6(proto=6), ipv6(proto=17)):
    assert {ecmp(ports(header, n)) for n in range(10000, 10032)} == {210, 211}
assert len({ecmp(p, entropy + inner) for p in ports4}) == 1
assert len({ecmp(ipv6(flow=n)) for n in range(32)}) == 1
policy.write_text("1")
assert len(set(map(ecmp, ports4))) == 1
policy.write_text("0")
frag4 = [ports(ipv4(proto=17, flags=0x2000), n) for n in range(1, 18)] + [
    ipv4(proto=17, flags=3)]
frag6 = [ipv6(proto=44)[:40] + pack("!BBHIHH", 17, 0, off, 42, port, 443) + bytes(20)
         for off in (1, 24) for port in range(1, 18)]
assert len(set(map(ecmp, frag4))) == len(set(map(ecmp, frag6))) == 1
hash_policy.write_text("2")
assert len(set(map(ecmp, ports4))) == 1
assert {ecmp(ipv6(flow=n)) for n in range(32)} == {210, 211}
hash_policy.write_text("1")
print("IPv4/IPv6 L4 and L3 hashing, entropy precedence and fragment affinity passed")

multipath(107, (210, 256))
assert route_weights(107) == [256]
assert ecmp(ipv4(), incoming=107) == 210
multipath(107, (210, 1), (211, 3))
assert route_weights(107) == [1, 3]
counts = [ecmp(ports(ipv4(proto=17), n), incoming=107) for n in range(20000, 20512)]
assert 75 < counts.count(210) < 181 and set(counts) == {210, 211}, counts.count(210)
print(f"Weighted multipath 1:3 passed ({counts.count(210)} and {counts.count(211)} flows)")

# Check path choice against the guest's IP FIB, including its per-netns seed.
seed = Path("/proc/sys/net/ipv4/fib_multipath_hash_seed")
if seed.exists():
    # Match both IPv4 nexthops' preferred source to isolate the hash decision.
    ip_cmd("addr", "add", "198.18.0.1/24", "dev", "v2")
    for family, src, dst, first, second, packet in (
            (4, "198.18.0.1", "198.51.100.10", "198.18.0.2", "198.18.0.3", ipv4),
            (6, "2001:db8:1::2", "2001:db8:3::1", "2001:db8:2::2", "2001:db8:2::3", ipv6)):
        fib_policy = Path(f"/proc/sys/net/ipv{family}/fib_multipath_hash_policy")
        # IPv6 host lookups may exclude unresolved neighbors before hashing.
        for gateway in (first, second):
            ip_cmd("neigh", "replace", gateway, "lladdr", "02:00:00:00:02:02",
                   "nud", "permanent", "dev", "v2")
        for mode, w1, w2, samples in (("1", 1, 3, 24), ("1", 2, 5, 8),
                                      ("1", 1, 1, 8), ("2", 2, 5, 2)):
            hash_policy.write_text(mode)
            fib_policy.write_text(mode)
            multipath(107, (210, w1), (211, w2))
            ip_cmd("route", "add", dst, "nexthop", "via", first, "dev", "v2", "weight", w1,
                   "nexthop", "via", second, "dev", "v2", "weight", w2)
            choices = []
            for key in ("12345", "67890"):
                seed.write_text(key)
                paths = []
                for proto in (6, 17):
                    for port in range(10100, 10100 + samples):
                        route = ip_cmd("route", "get", dst, "from", src, "ipproto", proto,
                                       "sport", port, "dport", 443).split()
                        gateway = route[route.index("via") + 1]
                        actual = ecmp(ports(packet(proto=proto, src=src), port), incoming=107)
                        assert actual == {first: 210, second: 211}[gateway], (
                            mode, w1, w2, key, proto, port, route, actual)
                        paths.append(actual)
                choices.append(paths)
            if mode == "1":
                assert choices[0] != choices[1]
            ip_cmd("route", "del", dst)
        print(f"IPv{family} FIB L4 and L3 selections matched for both seeds")

hash_policy.write_text("0")

stack = label(102, 42, False, 3) + inner
out = label(201, 41, False, 3) + label(202, 41, False, 3) + inner
assert forward(stack, ipv4(1384)) == out + ipv4(1384)
error(stack, ipv4(1385), 1384)
error(stack, ipv6(1385), 1384)
for packet in (ipv4(8100), ipv6(8100)):
    error(label(105, 1), packet)
    error(stack, packet, 1384)
for size, flags, options in ((1432, 0, b""), (8100, 0, bytes.fromhex("0703040194040000")),
                             (1428, 0x2002, b"")):
    packet = ipv4(size, flags=flags, options=options)
    send(stack + packet)
    payload = b""
    hlen = 20 + len(options)
    while len(payload) < size - hlen:
        frag = receive(b, MPLS)
        assert frag.startswith(out) and len(frag) <= 1396
        ip = frag[len(out):]
        assert len(ip) > hlen and checksum(ip[:hlen]) == 0
        assert unpack("!H", ip[2:4])[0] == len(ip)
        more = len(payload) + len(ip) < size
        offset = flags + len(payload) // 8
        assert unpack("!H", ip[6:8])[0] == (offset | (more << 13))
        if options:
            assert ip[20:hlen] == (b"\1" * 4 + options[4:] if payload else options)
        payload += ip[hlen:]
    assert payload == packet[hlen:]
print("PMTU, label overhead, IPv4 fragmentation and reassembly passed")

stats = MODE.with_name("label_stats")
assert stats.read_text().strip() == "0" and not label_stats()
stats.write_text("1")
route = ["-f", "mpls", "route", "replace", 108, "as", "208/209", "via", "inet",
         "10.0.2.2", "dev", "v2", "mtu"]
ip_cmd(*route, 1320)
assert "mtu 1320" in ip_cmd("-f", "mpls", "route", "get", 108)
assert "mtu 1320" in ip_cmd("-f", "mpls", "route", "show", 108)
for invalid in (67, 65536):
    result = subprocess.run(["ip", *map(str, route), str(invalid)], stderr=subprocess.PIPE)
    assert result.returncode != 0, invalid
assert len(forward(label(108, 5), ipv4(1312))) == 1320
error(label(108, 1), ipv6())
error(label(108, 5), ipv4(1313), 1312)
error(label(108, 5, False) + inner, ipv6(1309), 1308)
assert label_stats()[108] == dict(packets=4, bytes=1312 + 72 + 1313 + 1309 + 20,
                                  ttl_expired=1, mtu_exceeded=2, no_nexthop=0, drops=3)
ip_cmd(*route, 1500)
assert 108 not in label_stats()
error(label(108, 5), ipv4(1389), 1388)
ip_cmd(*route, 420)
MODE.write_text("2")
limited = forward(label(108, 1), ipv4(800))
assert len(limited) == 420
check_error(limited[8:], label(108, 1), ipv4(800), 0)
# A short quote can still carry the mandatory IP fields without the extension.
ip_cmd(*route, 100)
limited = forward(label(108, 1), ipv4(800))
assert len(limited) == 100 and limited[28:30] == bytes([11, 0])
assert limited[32:36] == bytes(4) and limited[36:] == ipv4(800)[:64]
assert checksum(limited[28:]) == 0
MODE.write_text("1")
ip_cmd("-f", "mpls", "route", "add", 111, "as", "/".join(["200"] * 20),
       "via", "inet", "10.0.2.2", "dev", "v2", "mtu", 68)
send(label(111, 5) + ipv4())
assert receive(b, MPLS, 0.15) is None and receive(a, IP, 0.15) is None
assert label_stats()[111]["mtu_exceeded"] == label_stats()[111]["drops"] == 1
print("MPLS route MTU, tunnel reply size and per-label accounting passed")

# A link flap must update the thresholds. Unregistering one nexthop clones
# the LFIB route, including the route MTU, without carrying stale counters.
ip_cmd("link", "add", "alt", "type", "veth", "peer", "name", "peer")
ip_cmd("link", "set", "alt", "up")
ip_cmd("addr", "add", "10.0.3.1/30", "dev", "alt")
ip_cmd("-f", "mpls", "route", "add", 112, "as", 212, "via", "inet", "10.0.3.2", "dev", "alt")
send(label(112, 8) + ipv4())
assert receive(b, MPLS, 0.15) is None
assert label_stats()[112]["no_nexthop"] == label_stats()[112]["drops"] == 1
ip_cmd("-f", "mpls", "route", "add", 109, "mtu", 1320,
       "nexthop", "as", 209, "via", "inet", "10.0.2.2", "dev", "v2", "weight", 1,
       "nexthop", "as", 219, "via", "inet", "10.0.3.2", "dev", "alt", "weight", 256)
assert route_weights(109) == [1, 256]
assert {ecmp(p, incoming=109) for p in flows} == {209}
# Removing a failed member must preserve the relative weights of both survivors.
hash_policy.write_text("1")
multipath(113, (213, 1), (214, 3))
expected = [ecmp(p, incoming=113) for p in ports4]
assert set(expected) == {213, 214}
ip_cmd("-f", "mpls", "route", "add", 114,
       "nexthop", "as", 213, "via", "inet", "10.0.2.2", "dev", "v2", "weight", 1,
       "nexthop", "as", 219, "via", "inet", "10.0.3.2", "dev", "alt", "weight", 256,
       "nexthop", "as", 214, "via", "inet", "10.0.2.2", "dev", "v2", "weight", 3)
assert [ecmp(p, incoming=114) for p in ports4] == expected
ip_cmd("link", "set", "peer", "up")
ip_cmd("neigh", "replace", "10.0.3.2", "lladdr", Path("/sys/class/net/peer/address").read_text().strip(),
       "nud", "permanent", "dev", "alt")
with socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(MPLS)) as peer:
    peer.bind(("peer", MPLS))
    for p in flows:
        send(label(109, 9) + p)
    assert receive(peer, MPLS)[:4] == label(219, 8)
ip_cmd("link", "set", "alt", "down")
while receive(b, MPLS, 0.05):
    pass
assert {ecmp(p, incoming=109) for p in flows} == {209}
assert [ecmp(p, incoming=114) for p in ports4] == expected
ip_cmd("link", "del", "alt")
assert label_stats().keys().isdisjoint({109, 112, 114})
assert [ecmp(p, incoming=114) for p in ports4] == expected
hash_policy.write_text("0")
assert ecmp(ipv4(), incoming=109) == 209
error(label(109, 8), ipv6(1317), 1316)
batch = "".join(f"route add {i} as 216 via inet 10.0.2.2 dev v2\n" for i in range(600, 850))
subprocess.run(["ip", "-f", "mpls", "-batch", "-"], text=True, input=batch, check=True)
for incoming in range(600, 850):
    assert ecmp(ipv4(), incoming=incoming) == 216
rows = label_stats()
assert all(rows[i]["packets"] == 1 and rows[i]["bytes"] == 48 for i in range(600, 850))
stats.write_text("0")
assert ecmp(ipv4(), incoming=600) == 216 and label_stats() == rows
print("Weight bounds, link failover and device removal passed")


def resize_table():
    limit = Path("/proc/sys/net/mpls/platform_labels")
    assert limit.read_text().strip() == "1000"
    for _ in range(32):
        limit.write_text("4096")
        limit.write_text("1000")


# Keep the dump larger than one page while counters are allocated and retired.
stats.write_text("1")
batch = "route replace 600 as 216 via inet 10.0.2.2 dev v2\n" * 256
with ThreadPoolExecutor(2) as jobs:
    resize = jobs.submit(resize_table)
    replace = jobs.submit(subprocess.run, ["ip", "-f", "mpls", "-batch", "-"],
                          text=True, input=batch, check=True)
    for _ in range(32):
        assert ecmp(ipv4(), incoming=600) == 216
        assert label_stats()[849] == rows[849]
    resize.result()
    replace.result()
assert ecmp(ipv4(), incoming=600) == 216
assert label_stats()[600]["packets"] >= 1
print("Concurrent LFIB resize, route replacement and counter reads passed")

# UDP_SEGMENT delivers three datagrams to P in one skb on GSO-capable veth.
ip_cmd("-f", "mpls", "route", "add", 110, "as", 210, "via", "inet", "10.0.2.2", "dev", "v2")
for af, dest, gateway, proto, hlen in (
        (socket.AF_INET, "198.51.100.66", "10.0.1.2", IP, 20),
        (socket.AF_INET6, "2001:db8:3::66", "2001:db8:1::2", IP6, 40)):
    ip_cmd("-n", sys.argv[1], "route", "add", dest, "encap", "mpls", 110, "via", gateway, "dev", "v1")
    for ttl, size, df in ((1, 400, True), (50, 1440, False), (50, 1440, True)):
        if not df and af == socket.AF_INET6:
            continue
        with ns_socket(sys.argv[1], af, socket.SOCK_DGRAM) as sock:
            if af == socket.AF_INET:
                sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
                sock.setsockopt(socket.IPPROTO_IP, 10, 2 if df else 0)  # IP_MTU_DISCOVER
            else:
                sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, ttl)
            sock.sendmsg([bytes(size * 3)], [(socket.IPPROTO_UDP, 103, pack("=H", size))],
                         0, (dest, 23456))
            if not df:
                assert [len(receive(b, MPLS)) for _ in range(6)] == [1392, 104] * 3
                continue
            raw = receive(a, proto)
            quote = raw[hlen + 8:2 * hlen + 16 + size]
            assert unpack("!HH", quote[hlen + 2:hlen + 6]) == (23456, size + 8)
            check_error(raw, label(110, ttl), quote, 0 if ttl == 1 else 1392)
    assert "mtu 1392" in ip_cmd("-n", sys.argv[1], "route", "get", dest)
assert label_stats()[110]["packets"] == 5
stats.write_text("0")
print("UDP GSO quotes, IPv4 fragmentation and learned IPv4/IPv6 PMTU passed")

# A tunneled error gets fresh forwarding TTLs but quotes the original stack.
MODE.write_text("2")
before = icmp_out_counts()
transport = label(201, 64, False, 3) + label(202, 64, False, 3) + label(333, 64, tc=1)
for packet, ttl, mtu in ((ipv4(), 1, 0), (ipv6(), 1, 0),
                         (ipv4(1400), 4, 1384), (ipv6(1400), 4, 1384)):
    stack = label(102, ttl, False, 3) + label(333, 9, tc=1)
    frame = forward(stack, packet)
    assert frame.startswith(transport)
    check_error(frame[len(transport):], stack, packet, mtu)
assert receive(a, (IP, IP6), 0.2) is None
MODE.write_text("1")
after = icmp_out_counts()
assert after == tuple(n + 1 for n in before), (before, after)
print("LSP return labels, ICMP quotes and per-type counters passed")

for bad in (b"\0\0", label(101, 8, False) + label(7, 55, False),
            label(101, 5) + ipv6()[:24], label(101, 5) + b"\x44" + bytes(19),
            label(101, 5) + bytes(20), expired + b"\x45", expired + ipv4()[:30],
            expired + b"\x60" * 40,
            expired + ipv4(src="0.0.0.0"), expired + ipv4(dst="224.0.0.1"),
            expired + ipv4(flags=1), expired + ipv4(proto=1)[:20] + bytes([3]) + bytes(23),
            expired + ipv6(proto=58), expired + ipv6(proto=0)[:40] + bytes([58]) + bytes(31),
            label(555, 1) + ipv4(), label(100, 1, False) + label(13, 1) + ipv4(),
            label(100, 1, False) * 31 + ipv4(), label(100, 1, False) + label(7, 1) + ipv6(),
            label(0, 1) + ipv6(), expired + b"\x10" * 80,
            expired + ipv4()[:10] + bytes(2) + ipv4()[12:],
            label(101, 1, False) + label(7, 55, False) + label(3, 0) + ipv4()):
    send(bad)
assert receive(a, (IP, IP6), 0.2) is None
assert receive(b, (MPLS, IP, IP6), 0.2) is None
print("Invalid, unknown and recursive ICMP inputs were suppressed")

# A peer that has exhausted its TTL error budget still needs PMTU feedback.
for filename, proto, make_ip, other, gateway in (
        ("ipv4/icmp_ratelimit", IP, ipv4, "198.51.100.68", "10.0.1.1"),
        ("ipv6/icmp/ratelimit", IP6, ipv6, "2001:db8:4::68", "2001:db8:1::1")):
    ip_cmd("route", "add", other, "via", gateway, "dev", "v1")
    limit = Path("/proc/sys/net") / filename
    limit.write_text("60000")
    for _ in range(12):
        send(expired + make_ip())
    count = 0
    while receive(a, proto, 0.2):
        count += 1
    assert 0 < count < 12, count
    error(expired, make_ip(src=other))
    send(expired + make_ip())
    assert receive(a, proto, 0.15) is None
    error(label(100, 5), make_ip(1400), 1392)
    limit.write_text("0")
    error(expired, make_ip())
    print(f"{filename}: {count}/12 TTL replies, PMTU and disabled peer limit passed")

# Direct replies must use the ingress VRF even when the main table has a route.
ip_cmd("link", "add", "blue", "type", "vrf", "table", "123")
ip_cmd("link", "set", "blue", "up")
ip_cmd("link", "set", "v1", "master", "blue")
ip_cmd("-6", "addr", "replace", "2001:db8:1::2/64", "dev", "v1", "nodad")
error(expired, ipv4())
error(expired, ipv6())
send(expired + ipv4(src="10.0.2.2"))
send(expired + ipv6(src="2001:db8:2::2"))
assert receive(b, (IP, IP6), 0.2) is None
ip_cmd("link", "set", "v1", "nomaster")
print("VRF replies and isolation passed")
