#!/bin/sh
# Runs pqchunter in containers of several Linux distributions and checks that it detects and
# rates what is installed there.
#
# Usage: scripts/distro-check.sh <pqchunter-cli binary> <out-folder> [image]...
# The binary must be built against an old glibc (for example in rockylinux/rockylinux:8) so it runs on
# every image. Each container installs OpenSSL, OpenSSH, nginx, PostgreSQL, Postfix and Apache with
# their default settings (whatever its package manager offers), then pqchunter scans the whole
# system, the repository's test fixtures, and runs the live OpenSSL check. Postfix's own view of its
# settings (`postconf`) is saved next to the results, to compare with what pqchunter read.
# Results go to <out-folder>/<image>/.
set -eu

bin=$(realpath "$1")
out=$(realpath -m "$2")
shift 2
[ $# -gt 0 ] || set -- ubuntu:22.04 ubuntu:24.04 ubuntu:26.04 ubuntu:26.10 debian:11-slim debian:12-slim debian:13-slim \
    kalilinux/kali-rolling quay.io/centos/centos:stream8 quay.io/centos/centos:stream9 \
    quay.io/centos/centos:stream10 rockylinux/rockylinux:8 rockylinux/rockylinux:9 rockylinux/rockylinux:10 \
    registry.access.redhat.com/ubi8/ubi registry.access.redhat.com/ubi9/ubi registry.access.redhat.com/ubi10/ubi \
    archlinux:latest
repo=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$out"

# Runs inside each container. Each package is installed on its own, so one that a distribution
# does not offer does not stop the others. Single quotes on purpose: it expands in the container.
# shellcheck disable=SC2016
inner='
set -u
installed=""
add() { installed="$installed $1"; }
if command -v apt-get >/dev/null; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq >/dev/null 2>&1
  if ! apt-get install -y -qq --no-install-recommends openssl ca-certificates >/dev/null 2>&1; then
    # A release past its end of support may have lost its security updates from the mirror.
    sed -i "/security/d" /etc/apt/sources.list 2>/dev/null
    rm -f /etc/apt/sources.list.d/*security* 2>/dev/null
    apt-get update -qq >/dev/null 2>&1
    echo "note: installed without security updates"
  fi
  # Postfix asks how mail is sent; "Internet Site" is its usual answer and writes a main.cf.
  echo "postfix postfix/main_mailer_type select Internet Site" | debconf-set-selections 2>/dev/null
  for p in openssl ca-certificates openssh-server nginx postgresql postfix apache2; do
    apt-get install -y -qq --no-install-recommends "$p" >/dev/null 2>&1 && add "$p"
  done
elif command -v dnf >/dev/null; then
  if ! dnf -q makecache >/dev/null 2>&1; then
    # A CentOS release past its end of life is kept only on the vault server.
    sed -i "s/^mirrorlist=/#mirrorlist=/; s|^#baseurl=http://mirror.centos.org|baseurl=http://vault.centos.org|" /etc/yum.repos.d/*.repo
    echo "note: using vault.centos.org"
  fi
  for p in openssl ca-certificates openssh-server nginx postgresql-server postfix httpd; do
    dnf install -y -q "$p" >/dev/null 2>&1 && add "$p"
  done
  # PostgreSQL writes its configuration files only when its data folder is made.
  [ -x /usr/bin/initdb ] && runuser -u postgres -- /usr/bin/initdb -D /var/lib/pgsql/data >/dev/null 2>&1
elif command -v pacman >/dev/null; then
  pacman -Syu --noconfirm >/dev/null 2>&1
  for p in openssl ca-certificates openssh nginx postgresql postfix apache; do
    pacman -S --noconfirm --needed "$p" >/dev/null 2>&1 && add "$p"
  done
  # The postgres account is created as expired in these images, which su refuses.
  chage -E -1 postgres 2>/dev/null
  [ -x /usr/bin/initdb ] && su postgres -s /bin/sh -c "initdb -D /var/lib/postgres/data" >/dev/null 2>&1
fi
. /etc/os-release
echo "system: $PRETTY_NAME"
echo "installed:$installed"
echo "openssl: $(openssl version 2>/dev/null)"
if command -v postconf >/dev/null; then
  { echo "version: $(postconf -h mail_version)"; echo "## postconf -n"; postconf -n; echo "## postconf -P"; postconf -P; } >/out/postconf.txt 2>&1
fi
cd /pq
./pqchunter-cli --output /out/system.json all --rules-dir /pq/rules/vendors >/out/system.txt 2>&1; echo "system exit: $?"
./pqchunter-cli --no-live-openssl --output /out/fixtures.json all --path /pq/fixtures --rules-dir /pq/rules/vendors >/out/fixtures.txt 2>&1; echo "fixtures exit: $?"
./pqchunter-cli --output /out/live.json openssl-live >/out/live.txt 2>&1; echo "live exit: $?"
'

for image in "$@"; do
    name=$(echo "$image" | tr ':/' '__')
    mkdir -p "$out/$name"
    (
        timeout 1500 docker run --rm \
            -v "$bin:/pq/pqchunter-cli:ro" -v "$repo/crates/pqchunter-rulepack/rules:/pq/rules:ro" -v "$repo/tests/fixtures:/pq/fixtures:ro" \
            -v "$out/$name:/out" "$image" sh -c "$inner" >"$out/$name/run.log" 2>&1 || echo "container: failed ($?)" >>"$out/$name/run.log"
        echo "done $image"
    ) &
done
wait
