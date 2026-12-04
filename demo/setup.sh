# shellcheck shell=bash
# Sourced, hidden, at the start of demo/demo.tape: builds the plugin into a
# throwaway directory and starts it on loopback with the example policy and
# config. Nothing leaves the machine: --skip-version-check stops OPA from
# asking GitHub for the latest release.
# Build output goes to build.log: on a cold module cache "go: downloading"
# lines would scroll the SETUP_OK marker out of what the tape waits on.
demo_dir=$(mktemp -d "${TMPDIR:-/tmp}/opa-authzen-demo.XXXXXX")
go build -o "$demo_dir/opa-authzen-plugin" ./cmd/opa-authzen-plugin >>"$demo_dir/build.log" 2>&1 || { tail -20 "$demo_dir/build.log"; return 1; }
cd example || return 1
# Refuse to start if something else already answers on 8181, or the demo
# would show that server's answers.
if curl -s -o /dev/null http://127.0.0.1:8181/health; then
  echo "setup.sh: port 8181 is in use" >&2
  return 1
fi
"$demo_dir/opa-authzen-plugin" run --server --skip-version-check \
  --addr 127.0.0.1:8181 --log-level error \
  --config-file config.yaml policy.rego >"$demo_dir/server.log" 2>&1 &
demo_pid=$!
for _ in $(seq 100); do
  curl -sf -o /dev/null http://127.0.0.1:8181/health && break
  kill -0 "$demo_pid" 2>/dev/null || { cat "$demo_dir/server.log" >&2; return 1; }
  sleep 0.2
done
curl -sf -o /dev/null http://127.0.0.1:8181/health || return 1
export PS1='\[\e[38;2;255;91;20m\]$\[\e[0m\] '
demo_cleanup() {
  kill "$demo_pid" 2>/dev/null
  wait "$demo_pid" 2>/dev/null
  cd .. && rm -rf "$demo_dir"
}
