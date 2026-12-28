#!/usr/bin/env bash
set -euo pipefail

platform=${1:?expected SDK platform}
out=${2:?expected new output directory}
mkdir "$out"
out=$(cd "$out" && pwd)
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target}"
sdk=crates/platform/ffi/sdk
mkdir "$out/include" "$out/lib"
cp "$sdk/cage.h" "$out/include/"
cp -R "$sdk/cage" "$out/include/"
cp "$sdk/example.c" "$sdk/README.md" LICENSE "$out/"
git rev-parse HEAD > "$out/REVISION"
mobile=(--no-default-features --features "$(tr -d '\r\n' < release/profiles/ffi-mobile.txt)")
example=(-std=c11 -Wall -Wextra -Werror -I"$out/include" "$out/example.c")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Override crate types only for SDK builds. Existing consumers use libffi.a.
build_elf() {
    local dir=$1
    shift
    cargo rustc --locked --release -p ffi --lib --crate-type staticlib,cdylib "$@" -- \
        -C link-arg=-Wl,-soname,libcage.so
    cp "$dir/libffi.so" "$out/lib/libcage.so"
    cp "$dir/libffi.a" "$out/lib/libcage.a"
}

case "$platform" in
    linux-x86_64|linux-aarch64)
        [[ "$platform" == "linux-$(uname -m)" ]]
        build_elf "$CARGO_TARGET_DIR/release"
        cc "${example[@]}" -L"$out/lib" -lcage -o "$work/shared"
        LD_LIBRARY_PATH="$out/lib" "$work/shared"
        cc "${example[@]}" "$out/lib/libcage.a" -lresolv -lgcc_s -lutil -lrt -lpthread -lm -ldl -lc -o "$work/static"
        "$work/static"
        ;;
    macos-x86_64|macos-aarch64)
        arch=$(uname -m)
        [[ "$platform" == "macos-${arch/arm64/aarch64}" ]]
        export LIBCLANG_PATH="$(dirname "$(xcrun --find clang)")/../lib"
        cargo rustc --locked --release -p ffi --lib --crate-type staticlib,cdylib \
            --no-default-features --features "$(tr -d '\r\n' < release/profiles/ffi-macos.txt)" -- \
            -C link-arg=-Wl,-install_name,@rpath/libcage.dylib \
            --print=native-static-libs="$out/lib/native.rsp"
        cp "$CARGO_TARGET_DIR/release/libffi.dylib" "$out/lib/libcage.dylib"
        cp "$CARGO_TARGET_DIR/release/libffi.a" "$out/lib/libcage.a"
        cc "${example[@]}" -L"$out/lib" -lcage -Wl,-rpath,"$out/lib" -o "$work/shared"
        otool -L "$work/shared" | grep -F '@rpath/libcage.dylib'
        "$work/shared"
        cc "${example[@]}" "$out/lib/libcage.a" "@$out/lib/native.rsp" -lbsm -lc++ -o "$work/static"
        "$work/static"
        ;;
    android-arm64-v8a|android-x86_64)
        case "$platform" in
            android-arm64-v8a) target=aarch64-linux-android ;;
            android-x86_64) target=x86_64-linux-android ;;
        esac
        rustup target add "$target"
        root="$ANDROID_NDK_HOME/toolchains/llvm/prebuilt/linux-x86_64"
        bin="$root/bin"
        key=${target//-/_}
        linker="$bin/${target}26-clang"
        export "CARGO_TARGET_${key^^}_LINKER=$linker"
        export "CC_$key=$bin/clang" "CXX_$key=$bin/clang++" "AR_$key=$bin/llvm-ar"
        export "CFLAGS_$key=--target=${target}26" "CXXFLAGS_$key=--target=${target}26"
        export CLANG_PATH="$bin/clang"
        export "BINDGEN_EXTRA_CLANG_ARGS_$key=--target=${target}26 --sysroot=$root/sysroot"
        cargo build --locked --release -p ffi --target "$target" "${mobile[@]}"
        cp "$CARGO_TARGET_DIR/$target/release/libffi.a" "$out/lib/libcage.a"
        # Pull only public API roots out of the archive. Keep the JNI layer in the app.
        python3 scripts/release/sdk-symbols.py android > "$work/symbols"
        roots=()
        echo '{ global:' > "$work/exports"
        while read -r symbol; do
            roots+=("-Wl,-u,$symbol")
            echo "$symbol;" >> "$work/exports"
        done < "$work/symbols"
        echo 'local: *; };' >> "$work/exports"
        native=("$out/lib/libcage.a" -Wl,-Bstatic -lc++ -Wl,-Bdynamic -ldl -lm -llog)
        "$linker" -shared -Wl,--no-undefined,-soname,libcage.so -Wl,--version-script,"$work/exports" \
            "${roots[@]}" "${native[@]}" -o "$out/lib/libcage.so"
        "$bin/llvm-nm" -D --defined-only -j "$out/lib/libcage.so" > "$work/exported"
        while read -r symbol; do grep -Fxq "$symbol" "$work/exported"; done < "$work/symbols"
        "$linker" "${example[@]}" -L"$out/lib" -lcage -o "$work/shared"
        "$linker" "${example[@]}" "${roots[@]}" "${native[@]}" -o "$work/static"
        ;;
    ios)
        export IPHONEOS_DEPLOYMENT_TARGET=17.0
        export LIBCLANG_PATH="$(dirname "$(xcrun --find clang)")/../lib"
        targets=(aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios)
        rustup target add "${targets[@]}"
        python3 scripts/release/sdk-symbols.py ios > "$work/symbols"
        roots=()
        while read -r symbol; do roots+=("-Wl,-u,_$symbol"); done < "$work/symbols"
        for target in "${targets[@]}"; do
            apple_sdk=iphonesimulator
            if [[ "$target" == aarch64-apple-ios ]]; then apple_sdk=iphoneos; fi
            export SDKROOT="$(xcrun --sdk "$apple_sdk" --show-sdk-path)"
            export "BINDGEN_EXTRA_CLANG_ARGS_${target//-/_}=-isysroot \"$SDKROOT\""
            cargo build --locked --release -p ffi --target "$target" "${mobile[@]}"
            mkdir "$work/$target"
            cp "$CARGO_TARGET_DIR/$target/release/libffi.a" "$work/$target/libcage.a"
            case "$target" in
                aarch64-apple-ios) triple=arm64-apple-ios17.0 ;;
                aarch64-apple-ios-sim) triple=arm64-apple-ios17.0-simulator ;;
                x86_64-apple-ios) triple=x86_64-apple-ios17.0-simulator ;;
            esac
            xcrun --sdk "$apple_sdk" clang -target "$triple" "${example[@]}" "${roots[@]}" \
                "$work/$target/libcage.a" -lc++ -lresolv -framework Security -framework SystemConfiguration \
                -framework CoreFoundation -o "$work/$target/example"
        done
        unset SDKROOT
        xcrun lipo -create "$work/aarch64-apple-ios-sim/libcage.a" \
            "$work/x86_64-apple-ios/libcage.a" -output "$work/libcage.a"
        xcodebuild -create-xcframework \
            -library "$work/aarch64-apple-ios/libcage.a" -headers "$out/include" \
            -library "$work/libcage.a" -headers "$out/include" \
            -output "$out/lib/Cage.xcframework"
        ;;
    *) echo "Unsupported platform: $platform" >&2; exit 1 ;;
esac
