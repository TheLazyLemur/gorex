#!/bin/sh
# Compares "rex terminfo setup --system", "remove --system" and status of
# Rex's FreeBSD CLI with GoRex's, which there also add and remove an Include
# line for the guard's directory at the top of /etc/ssh/ssh_config. It
# downloads Rex's CLI from its preview channel, checks it against the
# listing's sha256, cross-builds GoRex's, and runs each through the same
# steps on a FreeBSD machine that COMMAND reaches, from the state the machine
# was in, which it puts back after each. COMMAND runs a shell command line
# there, as an account that may sudo without a password; the steps add an
# account rexdiffu for the time they run. It prints the difference between
# what each printed and wrote, and fails if there is one. Run it from the
# repository's root:
#
#	tools/terminfo-system-diff-freebsd.sh ssh -p 2222 someone@freebsd-host
set -eu

[ $# -gt 0 ] || { echo "usage: $0 COMMAND..." >&2; exit 2; }
for c in curl jq go; do
	command -v "$c" >/dev/null || { echo "$c is needed" >&2; exit 1; }
done

case $("$@" uname -m) in
amd64) arch=amd64 zig=x86_64-freebsd ;;
arm64 | aarch64) arch=arm64 zig=aarch64-freebsd ;;
*) echo "no Rex CLI for that machine" >&2; exit 1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/dl" "$tmp/bin"

art=$(curl -fsSL https://blob.superlogical.com/api/releases/rex/preview | jq -r --arg f "rex-freebsd-$arch.tar.gz" '.artifacts[] | select(.filename == $f) | .downloadUrl + " " + .sha256')
curl -fsSL -o "$tmp/dl/rex.tar.gz" "${art% *}"
echo "${art#* }  $tmp/dl/rex.tar.gz" | shasum -a 256 -c - >/dev/null
tar -xzf "$tmp/dl/rex.tar.gz" -C "$tmp/dl"
mv "$tmp/dl/rex" "$tmp/bin/rex"

eval "$(tools/libghostty.sh "$zig")"
GOOS=freebsd GOARCH=$arch go build -o "$tmp/bin/gorex" ./cmd/rex

# The steps each CLI runs, as root, where it is $D/$1.
cat >"$tmp/bin/steps.sh" <<'EOF'
D=$(dirname "$0")
R=$D/$1
C=/etc/ssh/ssh_config
pw useradd rexdiffu -m
# rexdiffu runs the CLIs too, and writes what they print in a directory
# of its own.
chmod 755 "$D"
install -d -o rexdiffu "$D/u"
# run runs a step as root, asu as rexdiffu, and both print what it printed,
# with the random suffix of a temporary file taken out.
show() {
	echo "  exit $1"
	sed -e 's/^/  out| /' "$2.o"
	sed -e 's/\(\.[0-9][0-9]*\): permission denied/.N: permission denied/' -e 's/^/  err| /' "$2.e"
}
run() { echo "# $*"; "$R" "$@" >"$D/root.o" 2>"$D/root.e"; show $? "$D/root"; }
asu() { echo "# [u] $*"; su rexdiffu -c "cd && $R $* >$D/u/u.o 2>$D/u/u.e"; show $? "$D/u/u"; }
# files prints the top of the ssh configuration, and its mode, and the
# guard's rules.
files() {
	echo "## files"
	if [ -e $C ]; then stat -f '  %Lp %N' $C; head -3 $C | sed 's/^/  top| /'; else echo "  absent $C"; fi
	[ -f /etc/ssh/ssh_config.d/50-rex.conf ] && grep -v -e '^#' -e '^$' /etc/ssh/ssh_config.d/50-rex.conf | sed 's/^/  rule| /'
	return 0
}
# put makes the ssh configuration the machine's, after $1.
put() { { printf '%s' "$1"; cat "$D/ssh_config"; } >$C; }
status() { echo "# [u] status"; su rexdiffu -c "cd && $R terminfo status" | grep -e '^system guard:' -e '^downgrade:' -e '^Not' -e '^Ready' -e '^Fix'; su rexdiffu -c "cd && $R terminfo status --json" | grep system_include_line; }

run terminfo setup --system --dry-run
run terminfo setup --system --dry-run --json
asu terminfo setup --system
asu terminfo remove --system --json
run terminfo setup --system
files
status
run terminfo setup --system
run terminfo setup --system --json
asu terminfo setup --system
asu terminfo setup --system --json
# The machine's configuration again, with no Include line.
put ''
status
asu terminfo setup --system
asu terminfo setup --system --dry-run --json
run terminfo setup --system --dry-run --json
# An Include line, but not first.
put 'Host foo
  User x
Include "/etc/ssh/ssh_config.d/*.conf"
'
status
run terminfo setup --system
run terminfo setup --system --json
run terminfo remove --system --dry-run
files
# One first, after comments, but not setup's.
put '# mine
Include /etc/ssh/ssh_config.d/*.conf
'
status
run terminfo setup --system
run terminfo remove --system
files
# setup's own, removed.
put ''
run terminfo setup --system --json
asu terminfo remove --system
asu terminfo remove --system --dry-run
run terminfo remove --system --dry-run --json
run terminfo remove --system --json
files
cmp -s $C "$D/ssh_config" && echo "## the machine's configuration is back as it was"
run terminfo remove --system
asu terminfo remove --system --json
# Where there is no ssh configuration at all.
rm $C
run terminfo setup --system
files
run terminfo remove --system
files
pw userdel rexdiffu -r
EOF

# reset puts the machine back as it was found, from what save kept.
cat >"$tmp/bin/reset.sh" <<'EOF'
D=$(dirname "$0")
pw userdel rexdiffu -r 2>/dev/null
cp -p "$D/ssh_config" /etc/ssh/ssh_config
rm -rf /etc/ssh/ssh_config.d/50-rex.conf /usr/share/terminfo/x/xterm-rex /usr/share/terminfo/78/xterm-rex /usr/share/terminfo/r/rex /usr/share/terminfo/72/rex
rmdir /etc/ssh/ssh_config.d /usr/share/terminfo/x /usr/share/terminfo/78 /usr/share/terminfo/r /usr/share/terminfo/72 /usr/share/terminfo 2>/dev/null
tar -xpf "$D/saved.tar" -C / 2>/dev/null
exit 0
EOF
cat >"$tmp/bin/save.sh" <<'EOF'
D=$(dirname "$0")
cp -p /etc/ssh/ssh_config "$D/ssh_config"
cd / && tar -cf "$D/saved.tar" $(ls -d etc/ssh/ssh_config.d/50-rex.conf usr/share/terminfo/x/xterm-rex usr/share/terminfo/78/xterm-rex usr/share/terminfo/r/rex usr/share/terminfo/72/rex 2>/dev/null)
EOF

remote=$("$@" mktemp -d)
tar -czf - -C "$tmp/bin" . | "$@" "tar -xzf - -C $remote"
"$@" "sudo sh $remote/save.sh"
for cli in rex gorex; do
	"$@" "sudo sh $remote/reset.sh; sudo sh $remote/steps.sh $cli" >"$tmp/$cli.txt" 2>&1
done
"$@" "sudo sh $remote/reset.sh; sudo rm -rf $remote"
diff -u "$tmp/rex.txt" "$tmp/gorex.txt"
echo "same: GoRex's terminfo --system does what Rex's does on FreeBSD"
