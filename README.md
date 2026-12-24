<p align="center">
  <img src="web/obelisk-256.png" width="144" height="144" alt="Obelisk">
</p>

<h1 align="center">Obelisk</h1>

**The universal VPN client for OpenWrt.
One client, two cores, your whole subscription.**

One subscription can carry VLESS over REALITY, Trojan over gRPC, Shadowsocks and
Hysteria2 all at once. No single core handles all of that well. Obelisk reads the
subscription, works out which core can actually carry each server, and runs both
— sing-box in front owning the tunnel, Xray behind it for the protocols only it
supports. You get one list of servers and one switch.

*Русская версия: [README.ru.md](README.ru.md)*

[**Download v0.1.1**](https://github.com/HilistonGit/Obelisk/releases/tag/v0.1.1) · OpenWrt 24.10 / 25.12 · Linux

![Obelisk dashboard](docs/dashboard.png)

---

## Why this exists

Running a VPN on the router rather than on every device is the right shape for a
household: the TV, the console and the guest's phone all get the same routing,
and nobody installs anything. On OpenWrt the options for that are thin, and the
ones that exist tend to pick one core and stop there.

Obelisk is built for the router specifically:

- **Both cores, chosen per server.** Not "supports Xray *or* sing-box" — both,
  running together, picked per node from what the protocol actually needs.
- **The cores stay stock.** They are separate executables, downloaded from their
  own releases and never patched. Updating a core is replacing a file, not
  rebuilding Obelisk.
- **One static binary.** Pure Go, `CGO_ENABLED=0`, the web interface embedded.
  Deploying is copying one file. There is no build step, no `node_modules`, and
  no runtime to install.
- **It gets out of the way.** Obelisk owns exactly one nftables table and never
  touches anyone else's. It detects zapret and coexists with it — see below,
  because that turned out to be harder than it sounds.

## What it does

**Subscriptions.** Share links, base64, Clash YAML, sing-box JSON and Xray JSON.
Panels serve different formats to different clients, so the User-Agent is
selectable per subscription and the format actually received is shown — which is
usually the whole explanation for a subscription that looks empty.

**Split tunnelling, in three shapes.** One list, and a switch that says how to
read it: *proxy the list*, *bypass the list*, or *everything through the tunnel*.
Paste anything into the box — a URL from the address bar, `*.wildcard`, an IP, a
subnet, a keyword — and Obelisk tells you how it understood each line.

**Provider routing, merged with yours.** Many subscriptions ship their own list
of what should bypass the tunnel. Obelisk imports it and applies it *beneath*
your rules, so nothing you wrote can be overridden and nothing you wrote is lost
when you change provider.

**Capture modes.** TUN, TPROXY, REDIRECT, or proxy-only, switchable at runtime.

**Split DNS that is actually split.** Names that will be reached through the
tunnel are resolved through it; everything else is resolved directly. Building
that from the routing rules rather than declaring it is the difference between
the claim and the behaviour.

**Reachability, as two questions.** "Is there internet" is asked of hosts that
are never blocked. "Is the tunnel carrying anything" is asked of hosts that are
blocked, *through the core's own proxy* — reaching one is the only proof the
traffic really left through the tunnel. A single "connected" light cannot tell
those apart, and that is exactly the failure it hides.

**Live traffic, by route and by device.** The throughput chart is stacked by
where the bytes went — through the tunnel or around it. The connections panel
groups by which machine on the LAN is responsible, with names from the router's
DHCP leases.

**Auto-connect that survives a reboot.** On by default, and it retries: a router
comes back from a power cut before its WAN has finished dialling, so a single
attempt would fail on a link that is seconds away from working and leave the
tunnel down until somebody noticed. It stands down the moment you connect or
disconnect by hand — a client that reconnects against a decision you just made
is worse than one that never connects on its own.

**A CLI that is not an afterthought.** Everything the browser does, the command
line does, against the same daemon.

## Install

### OpenWrt · [v0.1.1](https://github.com/HilistonGit/Obelisk/releases/tag/v0.1.1)

Packages include the web interface, CLI and procd service. Download sing-box and Xray separately. Check free space with `df -h /overlay`. Run only one instance of Obelisk per router, including Docker.

Check `opkg print-architecture` on 24.10 or `cat /etc/apk/arch` on 25.12. Match the architecture exactly.

| Architecture | OpenWrt 24.10 | OpenWrt 25.12 |
|---|---|---|
| `x86_64` | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_x86_64.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_x86_64.apk) |
| `aarch64_cortex-a72` · Raspberry Pi 4 | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_aarch64_cortex-a72.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_aarch64_cortex-a72.apk) |
| `aarch64_cortex-a53` | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_aarch64_cortex-a53.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_aarch64_cortex-a53.apk) |
| `aarch64_cortex-a76` | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_aarch64_cortex-a76.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_aarch64_cortex-a76.apk) |
| `aarch64_generic` | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_aarch64_generic.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_aarch64_generic.apk) |
| `arm_arm1176jzf-s_vfp` | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_arm_arm1176jzf-s_vfp.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_arm_arm1176jzf-s_vfp.apk) |
| `arm_cortex-a7` | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_arm_cortex-a7.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_arm_cortex-a7.apk) |
| `arm_cortex-a7_neon-vfpv4` | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_arm_cortex-a7_neon-vfpv4.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_arm_cortex-a7_neon-vfpv4.apk) |
| `arm_cortex-a7_vfpv4` | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_arm_cortex-a7_vfpv4.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_arm_cortex-a7_vfpv4.apk) |
| `mips_24kc` | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_mips_24kc.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_mips_24kc.apk) |
| `mipsel_24kc` | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_mipsel_24kc.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_mipsel_24kc.apk) |
| `riscv64_riscv64` / `riscv64_generic` | [IPK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-24.10_riscv64_riscv64.ipk) | [APK](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/obelisk_0.1.1-r1_openwrt-25.12_riscv64_generic.apk) |

Copy one package and [SHA256SUMS](https://github.com/HilistonGit/Obelisk/releases/download/v0.1.1/SHA256SUMS) to the router’s `/tmp`. Run the block for your version. Install only after verification succeeds. Local APKs are unsigned and require `--allow-untrusted`.

**OpenWrt 24.10**

```sh
cd /tmp
pkg="obelisk_0.1.1-r1_openwrt-24.10_$(opkg print-architecture | sort -nk3 | tail -1 | awk '{print $2}').ipk"
grep -F "  $pkg" SHA256SUMS > obelisk.sha256 && sha256sum -c obelisk.sha256 && opkg update && opkg install "/tmp/$pkg"
```

**OpenWrt 25.12**

```sh
cd /tmp
pkg="obelisk_0.1.1-r1_openwrt-25.12_$(cat /etc/apk/arch).apk"
grep -F "  $pkg" SHA256SUMS > obelisk.sha256 && sha256sum -c obelisk.sha256 && apk update && apk add --allow-untrusted "/tmp/$pkg"
```

**First start**

```sh
obelisk core install all && /etc/init.d/obelisk enable && /etc/init.d/obelisk start
cat /etc/obelisk/access-token
```

Open `http://<LAN-IP>:24080` and enter the token. The service requires IPv4 on the `lan` interface. Keep the token private. Back up `/etc/obelisk` before upgrading.

**Linux** · Archives `obelisk-linux-<arch>-v0.1.1.tar.gz` · `amd64`, `arm64`, `armv6`, `armv7`, `mips`, `mipsle`, `riscv64`. ARM32 and MIPS32 builds omit persistent traffic history.

### Which rules apply

Obelisk checks enabled user rules first, then imported rules from the active server’s subscription, then the default route. Auto follows the selected server. To keep a domain direct, enable a `direct` rule. Disabled rules are skipped. In `share` mode, Obelisk detects both `zapret` and `zapret2` and creates routing rule 8900 for packets marked `0x40000000`.

Use the 25.12 APK for OpenWrt 25.12.7. Experimental Snapshot packages are marked `openwrt-snapshot` in the release. Snapshot compatibility depends on the build date.

### Docker · linux/amd64, linux/arm64

```sh
docker pull ghcr.io/hilistongit/obelisk:v0.1.1
docker run -d --name obelisk --restart unless-stopped --network host \
  --cap-add NET_ADMIN --cap-add NET_RAW --device /dev/net/tun \
  -v /etc/obelisk:/etc/obelisk ghcr.io/hilistongit/obelisk:v0.1.1
docker logs obelisk 2>&1 | grep token
```

Restrict port 24080 to your LAN. Preserve `/etc/obelisk` across upgrades. Publishing a GitHub release named `vX.Y.Z` builds the image and packages. Retry from Actions → Publish Obelisk with the release tag.

### Binary

```bash
make release                       # seven Linux targets into dist/
scp dist/obelisk-linux-arm64 root@router:/usr/bin/obelisk
ssh root@router 'obelisk core install all && obelisk daemon'
```

Cross-compiles to `amd64`, `arm64`, `armv7`, `armv6`, `mipsle`, `mips` and
`riscv64`. The cores are fetched at runtime for the architecture and libc the
router actually has — musl and glibc builds are not interchangeable, and the
wrong one fails with a "file not found" that names a file which is right there.

## Use

```bash
obelisk parse   <subscription>     # what is in it
obelisk plan    <subscription>     # which core takes each server, and why
obelisk route add "https://www.youtube.com/watch?v=..." "*.googlevideo.com" 142.250.0.0/15
obelisk route test rutracker.net   # what would happen to it
obelisk core update all            # update the cores in place, with rollback
obelisk daemon                     # web interface, API, cores
```

## Living with a DPI bypass

If you run [zapret](https://github.com/bol-van/zapret) or similar, the two
interfere in a way neither reports. In TUN mode every connection the LAN makes is
terminated by the core and re-opened from the router; zapret's injected packets
are locally generated, and a tunnel with `auto_route` captures exactly those. The
fakes go into the tunnel instead of to the provider, the DPI never sees them, and
transfers to hosts on zapret's list stall part-way through.

Measured on a live router, the same 10 MB download:

| | download |
|---|---|
| tunnel off, zapret on | 10 000 000 B @ 8.7 MB/s |
| tunnel on, zapret on, no accommodation | **21 102 B @ 844 B/s** |
| tunnel on, zapret **off** | 10 000 000 B @ 9.2 MB/s |
| tunnel on, zapret on, `share` mode | 10 000 000 B @ 7.6 MB/s |

Obelisk detects zapret and adds one routing rule that lets its packets out past
the tunnel. Nothing of zapret's configuration is touched — its strategies come
from upstream and change often. Both tools then do their job: zapret holds the
direct path, the tunnel takes what zapret cannot.

## How it fits together

```
        LAN ──► tun / tproxy / redirect
                     │
                sing-box  ── owns inbounds, routing, DNS
                     │
        ┌────────────┴────────────┐
     direct                    proxy
                                 │
                    ┌────────────┴────────────┐
            native outbound            SOCKS bridge ──► Xray
       (VLESS, Trojan, SS, Hysteria2)              (XHTTP, and anything
                                                    only Xray carries)
```

`docs/ARCHITECTURE.md` goes through the reasoning in depth — the topology, the
routing engine, the firewall marks, and a list of things that were wrong on real
hardware and how they were found. *(That document is in Russian.)*

## Building

```bash
make check      # gofmt, go vet, go test, and a smoke test of the web interface
make build      # one binary for this machine
make release    # every architecture
```

The interface is plain ES modules and CSS with no build step, embedded with
`go:embed`. `web/smoke.mjs` runs it under Node against a stub DOM and drives
every screen, which is what catches a handler a refactor left dangling — in a
browser that failure is a blank page and one console line.

## Status

Working and in daily use on a Raspberry Pi 4 running OpenWrt 24.10. Expect rough
edges; issues and pull requests are welcome.

## Licence

MIT — see [LICENSE](LICENSE). The cores are separate programs under their own
licences and are not modified or linked against.
