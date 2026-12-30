# Sourced by the other tools/ scripts: C cross compilers for the crates
# that build C code (aws-lc-sys, the crypto behind rustls). Bootlin musl
# toolchains, pinned by release and SHA-256, downloaded once into
# $RUDDI_TOOLCHAINS (default ~/.cache/ruddi-toolchains).
#   . tools/toolchains.sh
#   ruddi_toolchain arm-unknown-linux-musleabihf   # exports CC_<target>, AR_<target>
# Other targets (the host's own) keep the system C compiler.

RUDDI_TOOLCHAIN_RELEASE=stable-2026.08-1

ruddi_toolchain() {
    case "$1" in
        arm-unknown-linux-musleabihf)
            tc_arch=armv6-eabihf; tc_prefix=arm-buildroot-linux-musleabihf
            tc_sum=73521cb071ef27c529c223caf5e8f157d3b87a6d862d20f3a7a01b3e0eb3139e ;;
        armv7-unknown-linux-musleabihf)
            tc_arch=armv7-eabihf; tc_prefix=arm-buildroot-linux-musleabihf
            tc_sum=9147bafae4aa272321a3c6440d04d83b7e23411b2d344f875541d84c4444ba9b ;;
        aarch64-unknown-linux-musl)
            tc_arch=aarch64; tc_prefix=aarch64-buildroot-linux-musl
            tc_sum=b388c480a48e8e9f9b99e3d14e69219c4d61e5a2424a82faecb88a015b781a60 ;;
        x86_64-unknown-linux-musl)
            tc_arch=x86-64; tc_prefix=x86_64-buildroot-linux-musl
            tc_sum=78d3a4683d6ac47b5ee73bd5bce210b55eb93dff1b137c61298af97eb0d2b5a6 ;;
        *) return 0 ;;
    esac
    tc_name="$tc_arch--musl--$RUDDI_TOOLCHAIN_RELEASE"
    tc_dir="${RUDDI_TOOLCHAINS:-${XDG_CACHE_HOME:-$HOME/.cache}/ruddi-toolchains}"
    if [ ! -x "$tc_dir/$tc_name/bin/$tc_prefix-gcc" ]; then
        mkdir -p "$tc_dir"
        tc_tmp="$tc_dir/$tc_name.tar.xz.part"
        echo "fetching $tc_name" >&2
        curl -fsSL -o "$tc_tmp" \
            "https://toolchains.bootlin.com/downloads/releases/toolchains/$tc_arch/tarballs/$tc_name.tar.xz"
        if ! echo "$tc_sum  $tc_tmp" | sha256sum -c - > /dev/null; then
            echo "checksum mismatch for $tc_name" >&2
            rm -f "$tc_tmp"
            return 1
        fi
        tar -xJf "$tc_tmp" -C "$tc_dir"
        rm -f "$tc_tmp"
    fi
    tc_var=$(echo "$1" | tr '-' '_')
    export "CC_$tc_var=$tc_dir/$tc_name/bin/$tc_prefix-gcc"
    export "AR_$tc_var=$tc_dir/$tc_name/bin/$tc_prefix-ar"
}
