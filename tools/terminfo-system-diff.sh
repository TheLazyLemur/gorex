#!/bin/sh
# Compares "rex terminfo setup --system" and "remove --system" of Rex's Linux
# CLI with GoRex's, which only a Linux machine runs. It downloads Rex's CLI
# from its preview channel, checks it against the listing's sha256, builds
# GoRex's for the same Linux, and runs each in a container of its own, as
# root and as an account without root, through the same steps. It prints
# the difference between what each printed and wrote under
# /usr/share/terminfo and /etc/ssh, and fails if there is one. Without
# docker it skips. Run it from the repository's root:
#
#	tools/terminfo-system-diff.sh
set -eu

if ! command -v docker >/dev/null 2>&1 || ! docker info >/dev/null 2>&1; then
	echo "skip: no docker to run Linux containers with"
	exit 0
fi
for c in curl jq go; do
	command -v "$c" >/dev/null || { echo "$c is needed" >&2; exit 1; }
done

arch=$(docker version --format '{{.Server.Arch}}')
case $arch in
arm64) zig=aarch64-linux-gnu ;;
amd64) zig=x86_64-linux-gnu ;;
*) echo "no Rex CLI for linux/$arch" >&2; exit 1 ;;
esac

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/dl" "$tmp/bin"

art=$(curl -fsSL https://blob.superlogical.com/api/releases/rex/preview | jq -r --arg f "rex-linux-$arch.tar.gz" '.artifacts[] | select(.filename == $f) | .downloadUrl + " " + .sha256')
curl -fsSL -o "$tmp/dl/rex.tar.gz" "${art% *}"
echo "${art#* }  $tmp/dl/rex.tar.gz" | shasum -a 256 -c - >/dev/null
tar -xzf "$tmp/dl/rex.tar.gz" -C "$tmp/dl"
mv "$tmp/dl/rex" "$tmp/bin/rex"

eval "$(tools/libghostty.sh "$zig")"
GOOS=linux GOARCH=$arch go build -o "$tmp/bin/gorex" ./cmd/rex

# The steps each CLI runs, in a container where it is /x/$1.
cat >"$tmp/bin/steps.sh" <<'EOF'
R=/x/$1
useradd -m u
# run runs a step as root, asu as u, and both print what it printed, with
# the random suffix of a temporary file taken out, and the footer of a
# usage error, which differs for every command. Each account has files
# of its own, as root may not open another's in /tmp.
show() {
	echo "  exit $1"
	sed -e 's/^/  out| /' "$2.o"
	sed -e 's/\(\.[0-9][0-9]*\): permission denied/.N: permission denied/' -e '/^\(Run\|See\) ".* --help" for /d' -e 's/^/  err| /' "$2.e"
}
run() { echo "# $*"; "$R" "$@" >/tmp/root.o 2>/tmp/root.e; show $? /tmp/root; }
asu() { echo "# [u] $*"; su u -c "cd && $R $* >/tmp/u.o 2>/tmp/u.e"; show $? /tmp/u; }
# files prints what is installed: the entry's files, the guard's rules,
# and the modes of each.
files() {
	echo "## files"
	for f in x/xterm-rex 78/xterm-rex r/rex 72/rex; do
		p=/usr/share/terminfo/$f
		if [ -e "$p" ]; then echo "  $(stat -c %a "$p") $(sha256sum "$p" | cut -c1-16) $p"; else echo "  absent $p"; fi
	done
	find /etc/ssh -exec stat -c '  %a %n' {} + 2>/dev/null | sort
	[ -f /etc/ssh/ssh_config.d/50-rex.conf ] && grep -v -e '^#' -e '^$' /etc/ssh/ssh_config.d/50-rex.conf | sed 's/^/  rule| /'
	return 0
}
status() { echo "# status"; "$R" terminfo status | grep '^system guard:'; "$R" terminfo status --json | grep system_guard_state; }

asu terminfo setup --system
asu terminfo setup --system --json
asu terminfo setup --system --dry-run
asu terminfo setup --system --dry-run --json
asu terminfo remove --system
run terminfo setup --system --entry-only
run terminfo remove --system --json
run terminfo setup --system --dry-run
run terminfo setup --system --dry-run --json
files
status
run terminfo setup --system
files
status
run terminfo setup --system
run terminfo setup --system --json
# An account with a guard the system guard defers to, which its ssh
# configuration does not include, and no ssh to ask.
su u -c "cd && mkdir -p .config/rex && touch .config/rex/ssh_config && echo a.test >.config/rex/terminfo-hosts"
asu terminfo status
asu terminfo status --json
asu terminfo setup --system
asu terminfo remove --system
asu terminfo remove --system --json
echo x >/usr/share/terminfo/r/rex
asu terminfo setup --system
run terminfo setup --system --dry-run --json
run terminfo setup --system --json
files
rm /etc/ssh/ssh_config.d/50-rex.conf
asu terminfo setup --system
asu terminfo setup --system --json
mkdir -p /etc/ssh/ssh_config.d && echo junk >/etc/ssh/ssh_config.d/50-rex.conf
status
run terminfo setup --system --dry-run --json
run terminfo setup --system
files
status
run terminfo remove --system --dry-run
run terminfo remove --system --dry-run --json
run terminfo remove --system
files
status
run terminfo remove --system
# The same account once there is an ssh to ask: with the guard deferred
# to, without it, with its own, and with a SetEnv of its own first.
apt-get -qq update >/dev/null 2>&1 && apt-get -qq install -y openssh-client >/dev/null 2>&1
run terminfo setup --system --json
asu terminfo status
asu terminfo status --json
su u -c "rm ~/.config/rex/ssh_config"
asu terminfo status
asu terminfo setup
asu terminfo status
su u -c "cd && rm -r .ssh .config/rex/ssh_config && mkdir .ssh && echo SetEnv TERM=xterm-kitty >.ssh/config"
asu terminfo status
# An account whose XDG_CONFIG_HOME moves its guard from where the system
# guard looks, with a host recorded: without the guard looked at there,
# with it, and with its own included in other words than Rex's Include
# line.
xdg() { echo "# [u, XDG_CONFIG_HOME=~/xdg] $*"; su u -c "cd && XDG_CONFIG_HOME=\$HOME/xdg $R $* >/tmp/u.o 2>/tmp/u.e"; show $? /tmp/u; }
su u -c "cd && rm -r .ssh && mkdir -p xdg/rex && echo a.test >xdg/rex/terminfo-hosts"
xdg terminfo setup
xdg terminfo status
xdg terminfo status --json
su u -c "touch ~/.config/rex/ssh_config"
xdg terminfo status
su u -c "cd && rm .config/rex/ssh_config && echo 'Include ~/xdg/rex/ssh_config' >.ssh/config"
xdg terminfo status
xdg terminfo status --json
xdg terminfo setup
# A guard of the account's ssh configuration's own, as home-manager's
# module includes one, where the system guard is current.
mkdir /home/u/hm
printf '%s\n' 'Match exec "/bin/sh -c '\''[ x$TERM = xxterm-rex ]'\''"' '    SetEnv TERM=xterm-256color' >/home/u/hm/ssh_config
echo 'Include ~/hm/ssh_config' >/home/u/.ssh/config
chown -R u /home/u/hm /home/u/.ssh
asu terminfo status
asu terminfo status --json
asu terminfo setup --json
EOF

# Pulled first, so that no run's output holds the pull's progress.
docker pull -q debian:bookworm-slim >/dev/null
for cli in rex gorex; do
	docker run --rm --name "gorex-terminfo-$cli-$$" -v "$tmp/bin:/x:ro" debian:bookworm-slim sh /x/steps.sh "$cli" >"$tmp/$cli.txt" 2>&1
done
diff -u "$tmp/rex.txt" "$tmp/gorex.txt"
echo "same: GoRex's terminfo --system does what Rex's does"
