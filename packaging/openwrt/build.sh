#!/usr/bin/env bash
# Run as root on Linux after make release. APK must point at apk-tools 3 with mkpkg.
set -euo pipefail
version=${1:?version without v}
bin=${2:-dist}
out=${3:-dist/release}
apk=${APK:-apk}
test "$(id -u)" = 0
mkdir -p "$out"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
base=$tmp/data
mkdir -p "$base/usr/bin" "$base/etc/init.d" "$tmp/control"
install -m755 packaging/openwrt/obelisk.init "$base/etc/init.d/obelisk"
printf '2.0\n' > "$tmp/debian-binary"
deps="ca-bundle ip-full nftables kmod-tun"
pack() {
    local arch=$1 cpu=$2 apkarch=${3:-$1}
    install -m755 "$bin/obelisk-linux-$cpu" "$base/usr/bin/obelisk"
    cat > "$tmp/control/control" <<EOF
Package: obelisk
Version: $version-r1
Architecture: $arch
Depends: ${deps// /, }
Section: net
Maintainer: Obelisk contributors
License: MIT
Installed-Size: $(stat -c %s "$base/usr/bin/obelisk")
Description: Obelisk VPN client with embedded web UI and procd service
EOF
    tar --format=gnu -C "$tmp/control" -czf "$tmp/control.tar.gz" ./control
    tar --format=gnu -C "$base" -czf "$tmp/data.tar.gz" .
    tar --format=gnu -C "$tmp" -czf "$out/obelisk_${version}-r1_openwrt-24.10_$arch.ipk" ./debian-binary ./data.tar.gz ./control.tar.gz
    for series in 25.12 snapshot; do
    "$apk" mkpkg -I name:obelisk -I version:"$version-r1" -I arch:"$apkarch" -I license:MIT \
        -I "description:Obelisk VPN client with embedded web UI and procd service" \
        -I "depends:$deps" -F "$base" -o "$out/obelisk_${version}-r1_openwrt-${series}_$apkarch.apk"
    done
}
pack x86_64 amd64
for arch in aarch64_generic aarch64_cortex-a53 aarch64_cortex-a72 aarch64_cortex-a76; do pack "$arch" arm64; done
pack arm_arm1176jzf-s_vfp armv6
for arch in arm_cortex-a7 arm_cortex-a7_neon-vfpv4 arm_cortex-a7_vfpv4; do pack "$arch" armv7; done
pack mips_24kc mips
pack mipsel_24kc mipsle
pack riscv64_riscv64 riscv64 riscv64_generic
for file in "$bin"/obelisk-linux-{amd64,arm64,armv6,armv7,mips,mipsle,riscv64}; do
    tar -C "$bin" --mode=0755 --owner=0 --group=0 -czf "$out/$(basename "$file")-v$version.tar.gz" "$(basename "$file")"
done
(cd "$out" && sha256sum *.ipk *.apk *.tar.gz > SHA256SUMS)
