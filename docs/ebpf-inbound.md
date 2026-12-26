# eBPF transparent inbound

This document covers the mihomo eBPF transparent inbound: the local cgroup/TC
data path and the optional shared-network TC (hotspot) data path. The feature
is enabled only in builds with the `with_ebpf` build tag on Linux or Android.
Other platforms compile with a stub that returns an explicit unsupported error.

The eBPF business layer is extracted into the `github.com/CHIZI-0618/sing-ebpf`
dependency. BPF objects ship pre-generated inside that module, so a mihomo
build needs no clang step; the backend is pure Go and builds with
`CGO_ENABLED=0`.

## Supported environments

- Operating systems: Linux, Android.
- Architectures built by CI: linux/amd64, linux/arm64, android/arm64.
- Make targets: `linux-amd64-ebpf`, `linux-arm64-ebpf`, plus any build with
  `-tags "with_gvisor with_ebpf"`.
- Kernel: cgroup v2 with BPF support. The loader detects required kernel
  features at runtime and uses compatibility paths when optional helpers are
  missing.

Required kernel features:

- cgroup/sockaddr program types: connect4/connect6, sendmsg4/6, recvmsg4/6.
- BPF maps: hash, lpm_trie, array, and prog_array as used by the loader.
- cgroup inet sock release attach and `BPF_MAP_LOOKUP_AND_DELETE_ELEM` are
  optional; when either is missing the loader uses a compatibility path.

## Capabilities and kernel configuration

The process must be privileged or hold the following effective capabilities:

- `CAP_BPF` or `CAP_SYS_ADMIN` for BPF syscalls and cgroup attach.
- `CAP_NET_ADMIN` for shared-network TC qdisc attachment and route/sysctl setup.
- `CAP_NET_RAW` for raw socket operations used by the data path.
- The ability to raise `RLIMIT_MEMLOCK` enough for configured BPF maps.

The kernel needs at least `CONFIG_BPF`, `CONFIG_BPF_SYSCALL`, and
`CONFIG_CGROUP_BPF`. `CONFIG_BPF_JIT` is strongly recommended for throughput.
The shared-network path additionally needs `CONFIG_NET_CLS_BPF`.

## Build

The eBPF build is a normal Go build with the `with_ebpf` tag; it does not
require a BPF cross-compiler:

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags "with_gvisor with_ebpf" -o mihomo-ebpf .
```

Android ARM64 builds are covered by `.github/workflows/build-ebpf.yml`.

## Configuration

> **BREAKING CHANGE**: the top-level `mode: local/shared/hybrid` and the
> top-level `bypass-rule-set` keys were removed. Enabling now uses only
> `local.enable` / `shared.enable`, and bypass rule sets are configured
> per scope as `local.bypass-rule-set` / `shared.bypass-rule-set`.
> Configurations that still set `mode` or a top-level `bypass-rule-set`
> are rejected at startup with an explicit error (the keys are still
> decoded so the mistake cannot be silently ignored).
> Migration:
>
> ```diff
>   listeners:
>     - name: ebpf-inbound
>       type: ebpf
> -      mode: local
> -      bypass-rule-set:
> -        - geoip-cn
>        local:
> +        enable: true
> +        bypass-rule-set:
> +          - geoip-cn
>        shared:
> +        enable: false
> ```

Add an `ebpf` listener to the `listeners` section:

```yaml
listeners:
  - name: ebpf-inbound
    type: ebpf
    # enablement: explicit local.enable / shared.enable toggles. With no
    # explicit enablement, local interception is enabled by default.
    local:
      enable: true
      data-plane: cgroup      # cgroup (default) or tc
      cgroup-path: ""         # absolute cgroup v2 path; empty = auto-detect
      dns-mode: hijack        # hijack (default), respect_policy, or off
      ipv6: true
      bypass-private-address: true
      bypass-exclude:
        - 100.64.0.0/10   # keep intercepting even with bypass-private-address
      bypass-rule-set:
        - geoip-cn
      include-uid: []
      include-uid-range: []
      exclude-uid: []
      exclude-uid-range: []
      include-android-user: []   # Android only
      include-package: []        # Android only
      exclude-package: []        # Android only
      bypass-port: []
      bypass-port-range: []
    shared:
      enable: false
      data-plane: packet_rewrite # packet_rewrite (default) or socket_assign
      interface: [wlan0]        # downstream interfaces (required when shared enabled)
      dns-mode: hijack
      ipv6: true
      bypass-private-address: true
      bypass-exclude:
        - 100.64.0.0/10
      bypass-rule-set:
        - geoip-cn
      include-source-cidr: []
      exclude-source-cidr: []
      include-mac-address: []
      exclude-mac-address: []
      bypass-port: []
      bypass-port-range: []
```

Field behavior:

- enablement: use `local.enable` / `shared.enable` as independent toggles.
  `local.enable: true` enables only local interception, `shared.enable: true`
  enables only shared interception, enabling both enables hybrid. With no
  explicit enablement, local interception is enabled by default (shared off).
  A disabled scope is fully inert: its option block (data-plane, dns-mode,
  interface, bypass-rules, ...) is ignored and never validated, so a
  kept-as-template disabled scope cannot reject startup.
- `network`: `tcp`, `udp`, or both. Defaults to both when omitted.
- `udp-timeout`: UDP timeout in seconds. Omitted or zero uses 300 seconds.
- `local.data-plane`: `cgroup` (default) or `tc`. `cgroup` intercepts inner
  sockets connect()/sendmsg(); `tc` steers packets on the default interface.
- `local.cgroup-path`: absolute cgroup v2 directory for the cgroup data plane;
  requires `data-plane=cgroup`. Empty means auto-detect.
- `local.dns-mode` / `shared.dns-mode`: `hijack` (default), `respect_policy`,
  `respect_bypass`, or `off`. Every mode except `off` intercepts port 53 into
  the core's DNS pipeline and does so before bypass CIDRs, so a
  `bypass-rule-set` covering a domestic DNS address (for example CN_IP and
  223.5.5.5) no longer prevents fake-ip allocation. `hijack` intercepts before
  selector decisions: even a process in `exclude-uid` / `exclude-uid-range`
  has its queries answered by the core (real IP or fake-ip), while its later
  connections still bypass in kernel. `respect_policy` / `respect_bypass`
  intercept after selector decisions, so an excluded process keeps its queries
  out of the DNS pipeline (no fake-ip) and its connections bypass in kernel.
  `off` always passes 53 in kernel.
- `local.bypass-private-address`: private/groupcast/link-local destinations
  keep their real IP and pass in kernel. Default true.
- `local.bypass-exclude` / `shared.bypass-exclude`: CIDR prefixes that are
  force-intercepted ahead of every bypass decision. Traffic to these prefixes
  is always redirected to the proxy, even when `bypass-private-address`,
  `bypass-port`, or another bypass rule would otherwise let it pass in kernel.
  The kernel-level force-intercept check runs before all bypass checks. Any
  number of IPv4/IPv6 prefixes are accepted per scope (the force-intercept set
  is an LPM trie); duplicates are dropped, and prefixes may coexist with the
  DNS fake-ip range in the same address family.
  Typical use: keep a VPN/CGNAT range like Tailscale `100.64.0.0/10`
  intercepted so it can be routed through a proxy node.
  > **Tailscale example**: with `local.bypass-private-address: true`, tailnet
  > CGNAT addresses (100.64.0.0/10, and IPv6 fd7a:115c:a1e0::/48) would be
  > passed in kernel and never reach a `tailscale` outbound node. Add them to
  > `local.bypass-exclude` to force them into the proxy path.
- `local.bypass-rule-set` / `shared.bypass-rule-set`: rule provider tags whose
  internal CIDRs are published as pass decisions to the matching local or
  shared data plane.
  - Rule-set CIDRs are applied on startup only after the rule providers have
    loaded. Right after start there is a short window where the pass decisions
    are not yet in place; the rule-set update callback fills them in.
- `shared.data-plane`: `packet_rewrite` (default) or `socket_assign`.
- `shared.interface`: the downstream interfaces to take over (hotspot). Must
  not be empty when shared is enabled, and must not contain `lo`.
- `shared.default-interface`: allow the default interface to be shared too.
  By default the default interface is excluded from `shared.interface` (local
  interception already owns it); set true to keep it.
- `include-source-cidr` / `include-mac-address`: when an include source policy
  is configured, only the listed sources are intercepted on the shared plane
  (unlisted traffic passes in kernel); otherwise everything is intercepted.
- `include-uid`, `include-uid-range`, `exclude-uid`, `exclude-uid-range`:
  UID-based interception policy. Ranges use `start:end` syntax.
- Android only: `include-android-user`, `include-package`, `exclude-package`.
- `bypass-port`, `bypass-port-range`: destination ports that bypass in kernel.

## IPv4 and IPv6 behavior

The internal TCP and UDP listeners are created with explicit address families
(`tcp4`, `tcp6`, `udp4`, `udp6`) and IPv6 listeners set `IPV6_V6ONLY`. The
cgroup/shared redirect prefixes are selected automatically (IPv4 default
`127.128.0.0/9`) and must not overlap routable local traffic. IPv6 interception
is enabled per `ipv6` when the host provides IPv6 connectivity.

## Android differences

Android uses the same cgroup v2 mechanism but the effective cgroup hierarchy
and permission model differ by vendor. The auto-detected cgroup path can be
overridden with `local.cgroup-path`. Package policy is resolved to Android UIDs
and `include-android-user` maps a user ID to its per-user UID range. The DNS
tethering UID (1052) is not excluded by default. To let hotspot DNS bypass
interception, add it to `local.exclude-uid` and use
`local.dns-mode: respect_policy`; with `hijack`, port 53 is force-rewritten
regardless of UID policy.

SELinux must permit BPF map/program creation, cgroup attach, and socket
operations for the mihomo domain. On restricted Android builds the feature is
usually only usable from a root or Magisk-provided service context.

## Containers

A container running the eBPF inbound needs:

- `/sys/fs/cgroup` mounted read-write and containing the target cgroup v2 hierarchy.
- `CAP_BPF` (or `CAP_SYS_ADMIN`) and `CAP_NET_ADMIN`.
- `RLIMIT_MEMLOCK` not blocked by the container runtime.
- No seccomp profile that filters `bpf`, `setsockopt`, `netlink`, or `tc`.

For shared-network TC mode the container also needs the downstream interface
inside its network namespace and the `net.ipv4.conf.<iface>.route_localnet`
sysctl set on that interface.

## Diagnostics

The startup log lists the active data planes, listener port, DNS modes, and
bypass CIDR counts. Interface updates drive a retry scheduler with per-component
backoff; transient attach/reconcile failures are recovered automatically.

- Verifier failure: the log includes the program name, errno, and verifier log.
  Check kernel config/helpers, map capacity, and `RLIMIT_MEMLOCK`.
- Permission denied: verify root or `CAP_BPF`/`CAP_SYS_ADMIN`/`CAP_NET_ADMIN`,
  seccomp, Android SELinux, and container device policy.
- Attach failed: verify the configured cgroup path is a cgroup v2 mount, is
  writable, and is not already attached by another instance.
- Port conflict: the internal listener set binds an ephemeral port shared
  across the enabled protocol/family listeners. Startup rolls back all
  listeners if any bind fails; check `ss -lntup` for the reported port.

## Shutdown and cleanup

`Close()` is idempotent. It stops UDP sweeps, detaches BPF links, closes map
and program file descriptors, closes the internal listeners, removes
shared-network TC attachments and local routes, and unregisters the socket
protect function. No BPF objects are pinned by the implementation, so stopping
mihomo leaves no persistent program or map names.

## Relationship with TUN, TProxy, and Redir

The eBPF inbound intercepts sockets inside the selected cgroup or interface; it
is not a full TUN device and does not route all host traffic by itself. It can
coexist with TUN, TProxy, and Redir, but avoid attaching multiple transparent
inbound mechanisms to the same cgroup or interface unless you intentionally
split traffic with UID, CIDR, and `bypass-rule-set` policies. The shared mode
uses TC on named downstream interfaces and can be used for hotspot forwarding
while the cgroup path handles local apps.
