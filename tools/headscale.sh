#!/bin/sh
# Starts the tests' Headscale (internal/tailnettest), the podman container
# gorex-headscale: published on 127.0.0.1:18080 alone, its own DERP over
# HTTP and no internet DERP, MagicDNS names under gorex-test.ts.net, with
# the users the tests sign in as. Run it as
#
#	tools/headscale.sh DIR
#
# where DIR keeps its config.yaml for as long as the container runs. Its
# state lives in the container: remove the container to start afresh.
set -eu
dir=${1:?usage: tools/headscale.sh DIR}
mkdir -p "$dir"
dir=$(cd "$dir" && pwd) # podman's mount needs an absolute path
cat >"$dir/config.yaml" <<'EOF'
server_url: http://127.0.0.1:18080
listen_addr: 0.0.0.0:8080
metrics_listen_addr: 127.0.0.1:9090
grpc_listen_addr: 127.0.0.1:50443
noise:
  private_key_path: /var/lib/headscale/noise_private.key
prefixes:
  v4: 100.64.0.0/10
  v6: fd7a:115c:a1e0::/48
  allocation: sequential
derp:
  server:
    enabled: true
    region_id: 999
    region_code: gorex
    region_name: GoRex tests
    stun_listen_addr: 127.0.0.1:3478
    private_key_path: /var/lib/headscale/derp_server_private.key
    automatically_add_embedded_derp_region: true
    ipv4: 127.0.0.1
  urls: []
  paths: []
  auto_update_enabled: false
database:
  type: sqlite
  sqlite:
    path: /var/lib/headscale/db.sqlite
dns:
  magic_dns: true
  base_domain: gorex-test.ts.net
  override_local_dns: false
unix_socket: /var/run/headscale/headscale.sock
unix_socket_permission: "0770"
EOF
# 0.29's CLI has auth register --auth-id, which tailnettest.Register runs.
podman run -d --name gorex-headscale -p 127.0.0.1:18080:8080 \
	-v "$dir/config.yaml:/etc/headscale/config.yaml:ro" \
	docker.io/headscale/headscale:0.29.8 serve
until curl -sf http://127.0.0.1:18080/health >/dev/null; do sleep 1; done
for u in gorex-test gorex-other; do
	podman exec gorex-headscale headscale users create "$u"
done
