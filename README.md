# mpls-router-enhanced

DKMS builds `mpls_router.ko` and `mpls_iptunnel.ko` together for each target
kernel. The package adds dual-stack ICMP errors, MPLS-aware path MTU
feedback, weighted multipath, traffic class policies and per-label counters.
It keeps the distribution kernel, `mpls_gso`, tunnel drivers and MPLS
netlink interface. Debian 13 with Linux 6.12 is the starting point for
testing. Support for 7.4-rc7 is experimental.

## Install and verify

Both MPLS modules must be replaceable. Check for `CONFIG_MPLS_ROUTING=m`,
`CONFIG_MPLS_IPTUNNEL=m`, `CONFIG_IPV6=y` and matching build headers with
`Module.symvers`. Obtain a matched `.deb` and `.sha256` pair from
[GitHub Releases](https://github.com/pppwaw/mpls-router-enhanced/releases)
or the [Packages run](https://github.com/pppwaw/mpls-router-enhanced/actions/workflows/packages.yml)
for your branch.
On Debian 13 with Linux 6.12, run these commands from the package directory.

```sh
sha256sum -c mpls-router-enhanced-dkms_0.3.0-1_all.deb.sha256
k=$(uname -r)
grep -E '^CONFIG_(MPLS_ROUTING|MPLS_IPTUNNEL|IPV6)=' "/boot/config-$k"
sudo apt install "linux-headers-$k" ./mpls-router-enhanced-dkms_0.3.0-1_all.deb
dkms status -m mpls-router-enhanced
for m in mpls_router mpls_iptunnel; do
    modinfo -k "$k" -n "$m"
    modinfo -k "$k" -F version "$m"
done
```

Check that DKMS reports `installed` for the target kernel. Both paths
should contain `updates/dkms/` and both versions should be `0.3.0`.
Secure Boot requires a trusted DKMS signing key.
The package replaces `mpls-router-dkms` 0.1.0. If you registered that version
manually, remove the old registration with
`sudo dkms remove -m mpls-router -v 0.1.0 --all` before installing.

**If either old module is loaded, reboot in a maintenance window.** Unloading
the router on a live system can remove label routes and interrupt forwarding.
After boot, load the pair and verify both running versions.

```sh
sudo modprobe mpls_iptunnel
cat /sys/module/mpls_router/version /sys/module/mpls_iptunnel/version
```

The native and enhanced modules cannot be mixed. Check third-party modules
that depend on the original router exports before upgrading. If installation
is interrupted, verify both module paths before rebooting.

To roll back, remove any persistent enhanced sysctls and routes that require
the extensions. Run `sudo apt remove mpls-router-enhanced-dkms`, confirm that
`modinfo -n mpls_router` and `modinfo -n mpls_iptunnel` point to distribution
modules and reboot in a maintenance window.

## Make transit hops visible

Assume a working A → P → B label-switched path (LSP) and a return route on B.
Configure each **incoming** interface in its own network namespace. The
`net.mpls.conf.<interface>.icmp` setting controls TTL and MTU exceptions.

| Value | Action | Where to use it |
| --- | --- | --- |
| `0` (default) | Drop expired and oversized packets silently. | Interfaces with unknown payloads or untrusted sources. |
| `1` | Route errors back to the source using the ingress VRF. | A PE or P with a route to the original sender. |
| `2` | Send errors towards the egress with the packet's selected nexthop and outgoing stack. The egress routes them back to the sender. | A transit P without customer IP routes. |

On P, enable error tunneling on the interface facing A.

```sh
sudo sysctl -w net.mpls.conf.awge1.input=1 net.mpls.conf.awge1.icmp=2
```

On B, enable IP forwarding for the relevant families. Allow MPLS on
`lo` when the egress pops multiple labels via loopback.

```sh
sudo sysctl -w net.mpls.conf.awge2.input=1 net.mpls.conf.awge2.icmp=1
sudo sysctl -w net.mpls.conf.lo.input=1
```

Keep `net.mpls.platform_labels` above the largest local label. Shrinking a
live table removes routes. For hop-by-hop tracing, use
`net.mpls.ip_ttl_propagate=1` and omit a fixed TTL on the ingress
encapsulation route. From A, run `traceroute -e -n 192.0.2.2` or
`traceroute -6 -e -n 2001:db8::2` with the actual service address.
Look for the router address and `<MPLS:L=…>` on each responding hop.

Enable errors only for trusted IP-over-MPLS traffic. Replies disclose labels
and part of the original packet. Spoofed source addresses can cause reflection.
Both modes require a usable source address and never fall back to each other.
Mode 2 sends directly through MPLS, bypassing the generating router's IP
OUTPUT chain. IPv6 needs a routable source beyond the local link. Both
families share the kernel's ICMP budget in each network namespace.
Time Exceeded also uses the kernel's peer limiter when available. If the
kernel keeps peer access private, MPLS tracks sources separately from IP
in a bounded cache per namespace. IPv4 keys include the ingress VRF.
Each of 64 buckets can hold 16 entries, evicting the oldest entry when full.
A zero peer interval skips that limit. IPv4 Fragmentation Needed and IPv6
Packet Too Big bypass the peer limit and still use the namespace budget.

## Forwarding and multipath

The effective IP MTU is the smaller of the link MTU and any route MTU,
less four bytes for **each outgoing label**, including retained labels.
A 1396-byte tunnel carrying four labels leaves 1380 bytes for IP.
Leave at least 1280 bytes plus label overhead for IPv6. The optional MTU
metric accepts 68 through 65535 and limits the entire outgoing MPLS packet.

The following examples use separate test labels. Let the control plane
manage routes it owns.

```sh
sudo ip -f mpls route replace 100 as 200/300 via inet 10.0.2.2 dev v2 mtu 1320
sudo ip -f mpls route replace 107 nexthop as 210 via inet 10.0.2.2 dev v2 weight 1 \
    nexthop as 211 via inet 10.0.3.2 dev v3 weight 3
sudo sysctl -w net.mpls.conf.v1.multipath_hash_policy=1
```

Weights use the existing netlink `rtnh_hops + 1` encoding (1–256). Some
[iproute2 versions](https://github.com/iproute2/iproute2/blob/v6.15.0/ip/iproute.c)
omit MPLS weights in text and JSON output. The tests read the binary route
dump and verify packet distribution.

All settings below live under `net.mpls.conf.<interface>`. Reapply them
when recreating an interface.

| Setting | Default | Behavior |
| --- | --- | --- |
| `multipath_hash_policy` | `0` | `0` keeps the Linux MPLS hash. `1` uses inner IP addresses, protocol and ports when available. `2` uses inner L3 addresses plus IPv6 protocol and flow label. |
| `multipath_label_only` | `0` | `1` overrides the hash policy and disables payload inspection for ECMP and entropy generation. Use for mixed services. |
| `auto_entropy` | `0` | `1` fills an operator-provisioned ELI/EL pair such as `as 206/7/12345` with a flow-derived label. Stack depth stays fixed. |
| `accept_eli` | `0` | `1` accepts an exposed top-level ELI/EL pair after upstream PHP. Enable only at a suitable egress. |
| `tc_map` | `0 1 2 3 4 5 6 7` | Maps incoming TC to each newly written label. Repeat one value eight times for fixed TC. |
| `use_dscp` | `0` | `1` prefers the inner IP DSCP on swap or push, falling back to `tc_map`. |
| `dscp_to_tc` | `DSCP >> 3` | 64 entries in 0–7. |
| `tc_to_dscp` | Eight `-1` entries | At IP pop, `-1` preserves DSCP. Values 0–63 rewrite it while preserving ECN. |
| `ecn` | `0` | `1` reserves the low TC bit for congestion marking across mappings. All routers in the domain must agree on the encoding. |
| `label_stats` | `0` | `1` counts packets matching local labels on this input. |

### How path selection follows Linux

* The [stock MPLS path](https://github.com/torvalds/linux/blob/v6.12/net/mpls/af_mpls.c#L157-L268)
  uses Jenkins hashing over up to four labels and visible IP fields.
  Equal weights keep the original modulo selection under policy 0.
* Policies 1 and 2 use the kernel flow dissector and
  [`fib_multipath_hash_from_keys()`](https://github.com/torvalds/linux/blob/v6.12/include/net/ip_fib.h)
  with the software IP FIB keys. With `CONFIG_IP_ROUTE_MULTIPATH=y`, IPv4
  and IPv6 share the namespace's
  [`net.ipv4.fib_multipath_hash_seed`](https://docs.kernel.org/networking/ip-sysctl.html).
  Otherwise the kernel helper uses its general flow hash. The module
  recomputes the inner hash because a cached hash can describe the tunnel.
* Unequal weights or an IP hash policy select a range using the kernel's
  `reciprocal_scale()` and the IP FIB's 31-bit rounding. MPLS keeps its
  own active nexthop list and label operations. The router caches the sum
  of usable weights when installing a route and updates it on link and
  device changes. A failed path needs no extra scan per packet.
  Neighbor reachability, hardware hashes and different member ordering
  can change the result.
  Changing membership may move flows. Linux
  [resilient nexthop groups](https://docs.kernel.org/networking/nexthop-group-resilient.html)
  and `RTA_NH_ID` are outside this module.
* The optional policies inspect at most 30 labels. Reserved label values
  do not contribute to the hash. An entropy label ends the search.
  Without a usable IP flow the label hash is retained. Automatic ELs use
  policy 1 unless label-only hashing is selected.

### Counters

```sh
sudo sysctl -w net.mpls.conf.v1.label_stats=1
sudo cat /proc/net/mpls_labels
```

The namespace-local table shows active labels with `packets`, `bytes`,
`ttl_expired`, `mtu_exceeded`, `no_nexthop` and `drops`. Enabled inputs
share the counters for each route. The first counted packet allocates the
counters. Under memory pressure a packet can go uncounted without affecting
forwarding. Bytes include received labels and exclude link headers.
A GSO aggregate counts as one received packet. An oversized
packet forwarded as fragments increments `mtu_exceeded` without a drop.
Neighbor failures after handoff are outside this count. Unknown labels use
the kernel's `rx_noroute` counter. Turning counting off freezes existing
values. Replacing or deleting a route, including replacement after device
removal, resets them.

Readers use RCU and a sequence counter to read the label table and its size
together. DKMS supplies a per-namespace sequence counter and writer lock
because stable kernels backport these independently. A dump can span several
reads and reflect route updates between rows.

The `skb:kfree_skb` tracepoint reports forwarding failures. Filter by
`mpls_forward` in the `mpls_router` module to distinguish a short header
(`PKT_TOO_SMALL`), an invalid protocol or entropy pair (`INVALID_PROTO`),
and a congestion mark on Not-ECT traffic (`IP_TUNNEL_ECN`, or `IP_INHDR`
on early 6.12). TTL expiry uses `IP_TTL_EXCEEDED` on 7.4-rc7 and `IP_INHDR`
on 6.12 and 6.18. Use `ttl_expired` for the specific label count.

## RFC coverage

The table describes data-plane behavior and its limits. It makes no claim
of full protocol conformance.

| Standard | Supported behavior and scope |
| --- | --- |
| [RFC 3032 §§2.3.2, 2.4.2](https://www.rfc-editor.org/rfc/rfc3032.html#section-2.3.2), [RFC 792](https://www.rfc-editor.org/rfc/rfc792.html), [RFC 4443 §3](https://www.rfc-editor.org/rfc/rfc4443.html#section-3) | Stop forwarding at top TTL 0 or 1. Modes 1 and 2 generate IPv4 Time Exceeded (11/0) or IPv6 Time Exceeded (3/0) on eligible traffic. Mode 2 uses the selected LSP with a fresh TTL of 64. |
| [RFC 3032 §§3.4–3.5](https://www.rfc-editor.org/rfc/rfc3032.html#section-3.4), [RFC 1191](https://www.rfc-editor.org/rfc/rfc1191.html), [RFC 8200 §5](https://www.rfc-editor.org/rfc/rfc8200.html#section-5), [RFC 8201](https://www.rfc-editor.org/rfc/rfc8201.html) | In modes 1 and 2, send IPv4 Fragmentation Needed (3/4) for DF, fragment eligible DF-clear IPv4 packets, or send IPv6 Packet Too Big (2/0). Transit routers never fragment IPv6. |
| [RFC 4884 §4](https://www.rfc-editor.org/rfc/rfc4884.html#section-4), [RFC 4950 §5](https://www.rfc-editor.org/rfc/rfc4950.html#section-5) | Include the full incoming stack, original TC, S and TTL in Time Exceeded and IPv4 Fragmentation Needed when space permits. ICMPv6 Packet Too Big reserves the entire 32-bit field for MTU. |
| [RFC 3443 §3](https://www.rfc-editor.org/rfc/rfc3443.html#section-3), [RFC 4182](https://www.rfc-editor.org/rfc/rfc4182.html) | Uniform TTL propagation to exposed IP or MPLS headers, Short Pipe PHP preserving the inner TTL, stacked Explicit NULL and local loopback pops without double decrement. Partial TTL model support. |
| [RFC 5462](https://www.rfc-editor.org/rfc/rfc5462.html), [RFC 3270](https://www.rfc-editor.org/rfc/rfc3270.html) | Preserve incoming MPLS TC by default on swap and push. Optional TC and DSCP maps cover classification and remarking. Queuing and scheduling remain with Linux traffic control. |
| [RFC 5129 §§4.2, 4.5–4.6](https://www.rfc-editor.org/rfc/rfc5129.html#section-4.2) | Optional low-bit congestion marking profile. Propagate marks on label operations, set CE on ECN-capable IP and drop marked Not-ECT traffic. Requires compatible classification and marking elsewhere in the domain. |
| [RFC 6790 §4](https://www.rfc-editor.org/rfc/rfc6790.html#section-4), [RFC 9017 §4](https://www.rfc-editor.org/rfc/rfc9017.html#section-4) | Honor entropy during selection, remove a pair exposed by a pop, set newly written EL TTL to zero and optionally fill configured slots. Reject missing or reserved values after ELI or XL in configured stacks. No ELC negotiation or general extended label processing. |
| [RFC 9790 §2.1.1.1](https://www.rfc-editor.org/rfc/rfc9790.html#section-2.1.1.1), [RFC 2992](https://www.rfc-editor.org/rfc/rfc2992.html) | Label-only hashing avoids payload guessing for ECMP when enabled. Weighted selection follows the hash-threshold approach described in RFC 2992. |

Exception handling supports ordinary IPv4 and IPv6 behind up to 30 labels.
Unknown routes, unrecognized payloads, non-initial fragments and recursive
ICMP errors get no reply. For GSO exceptions the kernel MPLS segmenter must
be available. One segment supplies the ICMP quote. DF-clear IPv4 segments
are fragmented individually.

For initial IPv4 and IPv6 encapsulation, `mpls_iptunnel` sets the TTL of
an explicitly configured entropy label to zero. The other labels retain the
route's TTL behavior. Initial TC remains zero and the kernel's encapsulation
MTU behavior is unchanged. The Linux per-namespace label table remains in
use. Ordinary IP traceroute needs no new daemon.
[RFC 8029 LSP Ping](https://www.rfc-editor.org/rfc/rfc8029.html), FEC
validation, BFD and pseudowire control require separate implementations.

## Build and test

The [Packages workflow](.github/workflows/packages.yml) checks the shared
sources and build guards, builds the Debian package and compiles both
packaged modules with DKMS against Debian 13 amd64 headers. It verifies
their versions, dependency and six matching private symbol CRCs. It also
compiles the fallback for private ICMP and peer helpers. Branch pushes,
pull requests and manual runs only upload Actions artifacts.
The namespace tests below require a host running the replacement modules.

Only pushing a **new** version tag publishes the tested `.deb` and its
`.sha256` file to GitHub Releases. The tag must match the upstream or full
Debian version in `debian/changelog`. For example, `0.3.0-1` accepts
`v0.3.0` or `v0.3.0-1`. Use a new Debian revision for packaging changes.
Existing releases are left intact.

From this source directory, build the Debian package with the following
commands.

```sh
sudo apt install build-essential debhelper dh-dkms
sh tests/build.sh
dpkg-buildpackage -b -us -uc
```

[DKMS](https://manpages.debian.org/trixie/dkms/dkms.8.en.html) builds
offline from `src/`. No kernel source tarball or patch step is needed.
The [pre-build check](src/prepare) uses kernel capabilities, with no minimum
or maximum release number. It checks the module configuration, bulk
rtnetlink registration, FIB hashing, route access and per-namespace ICMP
accounting. Missing required features cause a DKMS skip (exit 77).
Missing or mismatched build headers are errors. Check `dkms status` for
each kernel after updates, including vendor kernels with backports.

The two modules use `mplse_v1_` names for their six shared symbols so the
loader rejects either mixed pair, even with `CONFIG_MODVERSIONS=n`.
[The build](src/check-exports.awk) checks the symbol set, provider, export
types and namespaces against the target's `Module.symvers`. Kbuild computes
the pair's own [symbol versions](https://docs.kernel.org/kbuild/modules.html#module-versioning)
where enabled. These can differ from the native router's CRCs. They cannot
detect every change in kernel data structures or behavior. Rebuild for each
kernel and keep the original modules on disk.

After correcting the headers, retry with
`sudo dkms install -m mpls-router-enhanced -v 0.3.0 -k "$k"`.
For manual registration from this checkout, use
`sudo dkms install ./src -k "$(uname -r)"` and later
`sudo dkms remove -m mpls-router-enhanced -v 0.3.0 --all`.
Use one installation method per machine.

On a test host running the replacement, enable support for network
namespaces, veth, VRF and MPLS GSO. The tests require Python 3.12 or later.

```sh
sudo apt install iproute2 procps iputils-ping traceroute python3
sudo sh tests/netns.sh
```

The package includes the same tests under
`/usr/share/doc/mpls-router-enhanced-dkms/examples/`. They create and
remove three namespaces. Checks cover dual-stack traceroute, packet
checksums, label stacks, VRF isolation, fragmentation, learned PMTU, QoS,
entropy label TTL on IP encapsulation and weighted failover. The tests
check per-type ICMP counters, per-source limits and PMTU exceptions. They
also read label counters while resizing the table and replacing routes.
With IP multipath enabled they compare 336 MPLS path choices against
`ip route get` across two seeds, both IP families, TCP and UDP, and
equal and unequal weights.

The x86-64 QEMU tests cover Debian 13 (`6.12.38`, `6.12.107` and `6.12.121`)
and selected upstream builds from 6.12.0 through 7.4-rc7, including builds
without module versioning and with kernel debugging enabled. Other kernels,
architectures and vendor changes need their own verification.

### Keeping the Linux and DKMS sources aligned

Maintain both modules in the Linux fork's
[`net/mpls/`](https://github.com/pppwaw/linux/tree/5063c1f25b22cf92652c7c54e52a9a7a25c23bc0/net/mpls).
With both checkouts clean, run `sh scripts/sync-linux.sh ../linux` here.
The Linux checkout must contain the previous revision recorded in
[`tests/shared.sha256`](tests/shared.sha256) and the new revision at HEAD.
The script copies `mpls_forward.c`, `mpls_policy.c`, `mpls_error.c` and
`mpls_iptunnel.c` unchanged. It uses a three-way merge for `af_mpls.c` and
`internal.h`, stopping before writing any source on conflicts. Review the
diff and retest before committing. Run `sh tests/build.sh ../linux` to
check for pending Linux changes. CI verifies the pinned hashes offline.

DKMS retains its deployed TC identity map and payload-aware ECMP default.
Keep kernel adaptations in `Kbuild` and `compat.[ch]` where possible.
The pre-6.19 RTNL locking rule still uses the kernel version. Change the
private symbol prefix on incompatible changes to the pair's interface.

Use `icmp_ratelimit_skb` when exported. Otherwise DKMS checks
`icmp_global_allow` and `icmp_global_consume` independently and supplies
only the missing operations on the same per-namespace credit and timestamp.
The peer lookup and limiter must be usable together, including `inet_putpeer`
when lookups return owned references. Otherwise the bounded MPLS cache
supplies the peer limit. Review changes in `net/ipv4/icmp.c` and
`net/ipv4/inetpeer.c` as well as `net/mpls/` when updating the package.
Distribution fixes to bundled C files must be carried over explicitly.

## Related work

[Linux's original MPLS forwarding change](https://github.com/torvalds/linux/commit/0189197f441602acdca3f97750d392a895b778fd)
identified the TTL and MTU gaps. [Ze's MTU patch](https://github.com/ze-software/ze/blob/b914b8375a792c4daadff957c0f25976ffc95d95/deploy/kernel/runtime/patches/0002-mpls-ip-mtu.patch)
changes the kernel IP stack. [CoreRouter](https://github.com/valdijanio/CoreRouter/commit/6bfc20ff862e035c1415e5e55fc8acdfde30198e)
handles errors in userspace. [DANOS](https://github.com/danos/vyatta-dataplane/blob/84b1553657aeca5e920b41431ab8796f1bd23dc4/src/mpls/mpls_forward.c#L413-L637)
provides comparable diagnostics in its own forwarding plane.
