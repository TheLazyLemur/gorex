#!/bin/sh
# Builds libghostty-vt, which GoRex's terminals run on, and prints what cgo
# needs to link it. Run it as
#
#	eval "$(tools/libghostty.sh)"
#
# before go build, go test, go vet or go tool mygo, in every new shell. It
# builds once per Ghostty commit into a per-user cache, with a Zig it
# downloads there too, so it leaves any other Zig alone. An argument names a
# Zig target to build for instead of this machine, as x86_64-linux-gnu or
# x86_64-windows-gnu, and prints the C compiler for it as well.
set -eu

# The Ghostty commit of libghostty-vt v1.1.0 (tag vt-1.1.0, as Rex 1.1.0
# ships), three commits after the one go.mitchellh.com/libghostty's pinned
# version is built against, with the same C API, and the Zig it needs.
GHOSTTY_COMMIT=58deb5fb92503433c9da25047f9e7932b0ef1a2c
ZIG_VERSION=0.17.1

say() { echo "libghostty: $*" >&2; }

case "$(uname -s)" in
Darwin) os=macos cache_home="$HOME/Library/Caches" ;;
Linux) os=linux cache_home="${XDG_CACHE_HOME:-$HOME/.cache}" ;;
MINGW* | MSYS* | CYGWIN*) os=windows cache_home="$(cygpath -m "$LOCALAPPDATA")" ;;
*) say "no Zig for $(uname -s)" && exit 1 ;;
esac
case "$(uname -m)" in
arm64 | aarch64) arch=aarch64 ;;
x86_64 | amd64) arch=x86_64 ;;
*) say "no Zig for $(uname -m)" && exit 1 ;;
esac
cache="${GOREX_CACHE:-$cache_home/gorex}"

# The SHA-256 of each Zig download, from ziglang.org/download/index.json.
case "$arch-$os" in
aarch64-macos) zig_sum=75f1bc7a1e9852f17ec9a0c1895f767c4ec56d46bc8a834920eece1d0359dd8d ;;
x86_64-macos) zig_sum=9af07b20319fbd0c92ee46ad23e81d6a782b1aaea2cfb8dcbff35f1d2c7ddbb7 ;;
x86_64-linux) zig_sum=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a ;;
aarch64-linux) zig_sum=a1546d5646eb184437918d6635ca6b762a0e889eac09cef720ee7a1ed3fe7795 ;;
x86_64-windows) zig_sum=b03f477a1943673e02aca0f570e8030dffd536ce1f45cbc4d3326ec31159562e ;;
aarch64-windows) zig_sum=4789895bdb1e312a2ea73b2a7c0a0cc8d2ab62ba6976e834a7c54cf443377c15 ;;
esac

sha256() {
	if command -v sha256sum >/dev/null; then sha256sum "$1"; else shasum -a 256 "$1"; fi | cut -d' ' -f1
}

zig_dir="$cache/zig-$ZIG_VERSION"
zig="$zig_dir/zig"
[ "$os" = windows ] && zig="$zig.exe"
if [ ! -x "$zig" ]; then
	name="zig-$arch-$os-$ZIG_VERSION"
	ext=tar.xz
	[ "$os" = windows ] && ext=zip
	tmp="$(mktemp -d)"
	trap 'rm -rf "$tmp"' EXIT
	say "downloading Zig $ZIG_VERSION"
	curl -fsSL "https://ziglang.org/download/$ZIG_VERSION/$name.$ext" -o "$tmp/zig.$ext"
	got="$(sha256 "$tmp/zig.$ext")"
	if [ "$got" != "$zig_sum" ]; then
		say "Zig's download has SHA-256 $got, not $zig_sum"
		exit 1
	fi
	mkdir -p "$tmp/x" "$cache"
	if [ "$os" = windows ]; then
		# Git Bash's tar reads no zip files.
		powershell.exe -NoProfile -Command "Expand-Archive -LiteralPath '$(cygpath -m "$tmp/zig.zip")' -DestinationPath '$(cygpath -m "$tmp/x")'"
	else
		tar -xf "$tmp/zig.$ext" -C "$tmp/x"
	fi
	rm -rf "$zig_dir"
	mv "$tmp/x/$name" "$zig_dir"
fi

target="${1:-}"
# On Windows the C compiler is always Zig's, so the target is always named.
[ -z "$target" ] && [ "$os" = windows ] && target="$arch-windows-gnu"
out="$cache/libghostty-vt/$GHOSTTY_COMMIT/${target:-native}"
if [ ! -f "$out/.built" ]; then
	src="$cache/libghostty-vt/$GHOSTTY_COMMIT/src"
	if [ ! -f "$src/.fetched" ]; then
		say "fetching Ghostty $GHOSTTY_COMMIT"
		rm -rf "$src"
		git init -q "$src"
		git -C "$src" fetch -q --depth 1 https://github.com/ghostty-org/ghostty.git "$GHOSTTY_COMMIT"
		git -C "$src" -c advice.detachedHead=false checkout -q FETCH_HEAD
		touch "$src/.fetched"
	fi
	say "building libghostty-vt for ${target:-this machine}"
	rm -rf "$out"
	# The pkg-config files name the prefix, so the build goes where it stays.
	(cd "$src" && ZIG_GLOBAL_CACHE_DIR="$cache/zig-cache" "$zig" build \
		-Demit-lib-vt -Demit-xcframework=false -Doptimize=ReleaseFast \
		${target:+-Dtarget="$target"} --prefix "$out" >&2)
	touch "$out/.built"
fi

echo "export CGO_ENABLED=1"
echo "export PKG_CONFIG_PATH='$out/lib/pkgconfig'"
# Built-in Tailscale without its peer API, which would listen on every
# interface, as Rex builds it (internal/rex/tailscale_tag.go).
echo "export GOFLAGS='-tags=ts_omit_peerapiserver'"
if [ -n "$target" ]; then
	echo "export CC='$zig cc -target $target'"
fi
case "$target" in
*windows*) echo "export CGO_LDFLAGS_ALLOW='.*\\.lib'" ;;
esac
