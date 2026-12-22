#!/bin/sh
# Builds the aarch64 helpers in this directory (static, except the Bluetooth
# audio bridge) into ../assets/ and bin/.
set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
ANDROID_HOME="${ANDROID_HOME:-/opt/android-sdk}"
NDK="${ANDROID_NDK_HOME:-$(ls -d "$ANDROID_HOME"/ndk/* | sort -V | tail -1)}"
CC="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/clang"
STRIP="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/llvm-strip"

"$CC" --target=aarch64-linux-android29 -static -O2 -Wall -Wextra \
    -o "$DIR/../assets/zygote_exec" "$DIR/zygote_launcher.c"
"$STRIP" "$DIR/../assets/zygote_exec"
ls -la "$DIR/../assets/zygote_exec"

"$CC" --target=aarch64-linux-android29 -static -O2 -Wall -Wextra \
    -o "$DIR/bin/socket_exec" "$DIR/socket_exec.c"
"$STRIP" "$DIR/bin/socket_exec"
ls -la "$DIR/bin/socket_exec"

"$CC" --target=aarch64-linux-android29 -static -O2 -Wall -Wextra \
    -o "$DIR/../assets/oneos_essential_key" "$DIR/oneos_essential_key.c"
"$STRIP" "$DIR/../assets/oneos_essential_key"
ls -la "$DIR/../assets/oneos_essential_key"

"$CC" --target=aarch64-linux-android29 -static -O2 -Wall -Wextra \
    -o "$DIR/../assets/oneos_bpf_ringbuf" "$DIR/oneos_bpf_ringbuf.c"
"$STRIP" "$DIR/../assets/oneos_bpf_ringbuf"
ls -la "$DIR/../assets/oneos_bpf_ringbuf"

"$CC" --target=aarch64-linux-android29 -static -O2 -Wall -Wextra \
    -o "$DIR/../assets/guest_root" "$DIR/guest_root.c"
"$STRIP" "$DIR/../assets/guest_root"
ls -la "$DIR/../assets/guest_root"
# Guest su mount-namespace isolator (guest_su_isolate.so): a Zygisk API v4
# module staged into the guest's private modules tree by guest_runtime.sh.
# Shared, not static: it exports zygisk_module_entry only.
"$CC" --target=aarch64-linux-android29 -shared -fPIC -fvisibility=hidden -O2 -Wall -Wextra -Werror \
    -Wl,-soname,liboneos_su_isolate.so \
    -o "$DIR/../assets/guest_su_isolate.so" "$DIR/guest_su_isolate.c"
"$STRIP" "$DIR/../assets/guest_su_isolate.so"
ls -la "$DIR/../assets/guest_su_isolate.so"

# Bluetooth audio bridge (oneos_btaudio.cpp): dynamic, it needs the phone's
# libbinder_ndk.so; API 31 for AParcel_appendFrom.
"${CC}++" --target=aarch64-linux-android31 -O2 -Wall -Wextra -std=c++17 -static-libstdc++ \
    -o "$DIR/../assets/oneos_btaudio" "$DIR/oneos_btaudio.cpp" -lbinder_ndk -llog -ldl
"$STRIP" "$DIR/../assets/oneos_btaudio"
ls -la "$DIR/../assets/oneos_btaudio"
