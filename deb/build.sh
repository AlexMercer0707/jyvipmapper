#!/usr/bin/env bash
# 在 Linux（GitHub Actions ubuntu-latest 或任意带 clang/lld 的 Linux）上交叉编译 iOS arm64 二进制并打成 rootless .deb。
# 不需要 macOS、不需要 Xcode。
#
# 需要：
#   - clang、lld（apt: clang lld）
#   - iPhoneOS SDK（含 Headers + .tbd 存根），由环境变量 SDK 指定，例如 /opt/sdk/iPhoneOS15.6.sdk
#   - dpkg-deb（apt: dpkg-dev）
set -euo pipefail

cd "$(dirname "$0")"

: "${SDK:?请设置 SDK 为 iPhoneOS SDK 目录（含 System/Library/Frameworks 与 usr/lib/*.tbd）}"
: "${CC:=clang}"

VERSION=$(awk -F': ' '/^Version:/{print $2}' packaging/control | tr -d '\r')
ARCH=iphoneos-arm64

rm -rf build dist pkg
mkdir -p build dist pkg/DEBIAN pkg/var/jb/usr/local/bin pkg/var/jb/Library/LaunchDaemons

echo "==> compiling (SDK=$SDK)"
$CC -target arm64-apple-ios15.0 \
    -isysroot "$SDK" \
    -O2 -Wall -Wextra -Wno-unused-parameter -Wno-unused-function \
    -fno-stack-protector \
    -o build/jyvipmapper \
    src/main.c \
    -framework CoreFoundation \
    -framework Security \
    -fuse-ld=lld

file build/jyvipmapper || true

# 可选：ldid 伪签名（arm64 上更稳妥；没有 ldid 也能在越狱环境运行）
if command -v ldid >/dev/null 2>&1; then
    echo "==> ldid -S"
    ldid -S build/jyvipmapper
else
    echo "==> ldid 不存在，跳过伪签名"
fi

echo "==> staging"
install -m 755 build/jyvipmapper pkg/var/jb/usr/local/bin/jyvipmapper
install -m 644 resources/com.jy.vipmapper.plist pkg/var/jb/Library/LaunchDaemons/com.jy.vipmapper.plist

install -m 644 packaging/control pkg/DEBIAN/control
sed -i "s/^Installed-Size:.*/Installed-Size: $(du -sk pkg/var 2>/dev/null | cut -f1)/" pkg/DEBIAN/control

for s in postinst prerm; do
    install -m 755 "packaging/$s" "pkg/DEBIAN/$s"
done

echo "==> building deb"
# -Zxz：老版本 dpkg / iOS 上的 Sileo 对 zstd 支持不一，统一用 xz 兼容性最好
dpkg-deb -Zxz --build --root-owner-group pkg "dist/jyvipmapper_${VERSION}_${ARCH}.deb"
ls -lh dist/
dpkg-deb -I "dist/jyvipmapper_${VERSION}_${ARCH}.deb"
dpkg-deb -c "dist/jyvipmapper_${VERSION}_${ARCH}.deb"
sha256sum dist/*.deb | tee dist/SHA256SUMS.txt
