#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
set -euo pipefail
mobile=$(cd "$(dirname "$0")" && pwd)
base="$mobile/../.local/bynet-mobile"
core="$base/core"
pinned=36c518d82febfc36a2ce65ab5557ab14948e9afa
mkdir -p "$base"
if [[ ! -d "$core" ]]; then
 git clone --depth 1 --branch v1.14.7 https://github.com/SagerNet/sing-box.git "$core"
fi
[[ $(git -C "$core" rev-parse HEAD) == "$pinned" ]] || { echo 'Engine source mismatch' >&2; exit 1; }
mkdir -p "$core/experimental/bynet"
cp "$mobile"/engine/bynet/*.go "$core/experimental/bynet/"
cp "$mobile/engine/libbox/bynet.go" "$core/experimental/libbox/bynet.go"
cd "$core"
export GOPATH="$base/tools/gopath" GOCACHE="$base/tools/gocache" GOTELEMETRY=off
export PATH="$base/tools/go/bin:$GOPATH/bin:$PATH"
go install github.com/sagernet/gomobile/cmd/gomobile@v0.1.13
go install github.com/sagernet/gomobile/cmd/gobind@v0.1.13
flags=(-trimpath -tags with_gvisor,badlinkname,tfogo_checklinkname0 -ldflags '-s -w -checklinkname=0 -X github.com/sagernet/sing-box/constant.Version=1.14.7')
case "${1:-android}" in
 android)
  export JAVA_HOME="${JAVA_HOME:-$base/tools/jdk}" ANDROID_HOME="${ANDROID_HOME:-$base/tools/sdk}"
  export ANDROID_NDK_HOME="${ANDROID_NDK_HOME:-$ANDROID_HOME/ndk/28.0.13004108}"
  export ANDROID_USER_HOME="$base/tools/android-user" PATH="$JAVA_HOME/bin:$PATH"
  mkdir -p "$mobile/android/app/libs"
  gomobile bind "${flags[@]}" -target "${BYNET_ANDROID_TARGET:-android/arm64}" -androidapi 26 -javapkg=net.bynet -libname=bynet -o "$mobile/android/app/libs/bynet.aar" ./experimental/bynet
 ;;
 ios)
  mkdir -p "$mobile/ios/Frameworks"
  gomobile bind "${flags[@]}" -target ios,iossimulator -iosversion 16.0 -libname=bynet -o "$mobile/ios/Frameworks/Bynet.xcframework" ./experimental/bynet
 ;;
 test) go test "${flags[@]}" ./experimental/bynet ;;
 *) exit 2 ;;
esac
