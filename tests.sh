#!/usr/bin/env bash
# Behavior tests for an already-built image; CI runs them before Trivy and publish.
#
#   IMAGE=<ref> ./tests.sh                   runtime image
#   IMAGE=<ref> TARGET=builder ./tests.sh    builder image
#   NODE_MAJOR=<n>                           also assert the image runs that Node major
#   TESTS=smoke                              the subset CI repeats for arm64 under QEMU: binaries,
#                                            routing, compression, types, Loki delivery and a clean
#                                            stop. The healthcheck (750 ms timeouts) is left out.
#
# Every container runs with --network none: requests are made from inside the
# container, and the Loki mock listens on the container's own loopback.
# jq filters and literal ${...} canaries are single-quoted on purpose.
# shellcheck disable=SC2016
set -euo pipefail

IMAGE="${IMAGE:?set IMAGE to the image under test}"
TARGET="${TARGET:-runtime}"
NODE_MAJOR="${NODE_MAJOR:-}"
TESTS="${TESTS:-all}"
[ "$TESTS" = all ] || [ "$TESTS" = smoke ] || { echo "TESTS must be all or smoke" >&2; exit 2; }
LABEL="nginx-nodejs.tests=$$"
pass=0
fail=0

ok() { pass=$((pass + 1)); echo "ok   - $1"; }
not_ok() { fail=$((fail + 1)); echo "FAIL - $1" >&2; }
check() {
    local name="$1"; shift
    if "$@" >/dev/null 2>&1; then ok "$name"; else not_ok "$name"; fi
}
finish() {
    echo "$pass passed, $fail failed"
    [ "$fail" -eq 0 ]
}
cleanup() {
    docker ps -aq --filter "label=$LABEL" | xargs -r docker rm -f >/dev/null 2>&1 || true
    docker volume ls -q --filter "label=$LABEL" | xargs -r docker volume rm >/dev/null 2>&1 || true
    [ -z "${fixture:-}" ] || rm -rf "$fixture"
    [ -z "${elf_dir:-}" ] || rm -rf "$elf_dir"
}
trap cleanup EXIT

node_major_is() {
    docker run --rm --init --network none --label "$LABEL" --entrypoint /usr/bin/timeout "$IMAGE" 20 \
        node -e "process.exit(process.versions.node.startsWith('$NODE_MAJOR.') ? 0 : 1)"
}

if [ "$TARGET" = builder ]; then
    check "builder: node, npm, zip, zstd and brotli run as UID 1000 without nginx" \
        docker run --rm --init --network none --label "$LABEL" --entrypoint /usr/bin/timeout "$IMAGE" 20 \
        sh -c 'node --version && npm --version && zip -v && zstd --version && brotli --version && test "$(id -u)" = 1000 && ! command -v nginx'
    [ -z "$NODE_MAJOR" ] || check "builder: node is major $NODE_MAJOR" node_major_is
    finish
    exit
fi
[ "$TARGET" = runtime ] || { echo "TARGET must be runtime or builder" >&2; exit 2; }

# One HTTP request from inside container $1 without decompressing, printed as
# JSON: {status, headers, raw, body, decoded}. `raw` keeps duplicate headers that `headers` merges.
# Args: container method path [headers-json [source-address]]. Any 127.0.0.0/8 address reaches Nginx.
read -r -d '' PROBE <<'JS' || true
const http = require('node:http');
const zlib = require('node:zlib');
const [method, path, headers = '{}', localAddress = ''] = process.argv.slice(1);
const request = http.request({ host: '127.0.0.1', port: 8080, method, path, headers: JSON.parse(headers), ...(localAddress && { localAddress }), timeout: 5000 }, response => {
  const chunks = [];
  response.on('data', chunk => chunks.push(chunk));
  response.on('end', () => {
    const raw = Buffer.concat(chunks);
    const encoding = response.headers['content-encoding'];
    let decoded = raw;
    try { decoded = encoding === 'br' ? zlib.brotliDecompressSync(raw) : encoding === 'gzip' ? zlib.gunzipSync(raw) : raw; } catch {}
    console.log(JSON.stringify({ status: response.statusCode, headers: response.headers, raw: response.rawHeaders, body: raw.toString('utf8'), decoded: decoded.toString('utf8') }));
  });
});
request.on('timeout', () => request.destroy(new Error('timeout')));
request.on('error', error => { console.error(error.message); process.exit(1); });
request.end();
JS
probe() {
    local container="$1"; shift
    docker exec "$container" node -e "$PROBE" "$@"
}
# expect <name> <container> <jq-filter> <method> <path> [headers-json [source-address]]
expect() {
    local name="$1" container="$2" filter="$3"; shift 3
    local out
    if out="$(probe "$container" "$@")" && jq -e "$filter" >/dev/null <<<"$out"; then ok "$name"; else not_ok "$name"; echo "  got: ${out:-<no response>}" | cut -c1-600 >&2; fi
}
wait_healthy() {
    local i
    for i in $(seq 1 60); do
        docker exec "$1" node /etc/nginx-nodejs/healthcheck.mjs >/dev/null 2>&1 && return 0
        [ "$(docker inspect -f '{{.State.Running}}' "$1")" = true ] || return 1
        sleep 1
    done
    return 1
}
# Ready without the healthcheck: the health route answers 200 through Nginx.
wait_ready() {
    local i
    for i in $(seq 1 90); do
        [ "$(probe "$1" GET /ready 2>/dev/null | jq -r .status 2>/dev/null)" = 200 ] && return 0
        [ "$(docker inspect -f '{{.State.Running}}' "$1")" = true ] || return 1
        sleep 2
    done
    return 1
}
wait_loki() {
    local i
    for i in $(seq 1 60); do
        docker exec "$1" sh -c 'grep -q 0123456789abcdef0123 /tmp/loki.jsonl 2>/dev/null' && return 0
        sleep 1
    done
    return 1
}
# wait_log <container> <line-prefix>: a helper container has printed it.
wait_log() {
    local i
    for i in $(seq 1 120); do
        grep -q "^$2" <<<"$(docker logs "$1" 2>&1)" && return 0
        sleep 0.5
    done
    return 1
}
websocket() {
    docker exec "$1" node -e "
const http = require('node:http');
http.request({ host: '127.0.0.1', port: 8080, path: process.argv[1], headers: { Connection: 'Upgrade', Upgrade: 'websocket' }, timeout: 5000 })
  .on('upgrade', (response, socket, head) => {
    let body = head.toString();
    socket.on('data', chunk => { body += chunk; });
    socket.on('end', () => process.exit(response.statusCode === 101 && body.includes('upgraded') ? 0 : 1));
  })
  .on('response', () => process.exit(1))
  .on('error', () => process.exit(1))
  .end();" "$2"
}
# jq helper for filters: how many times the response carried header $k.
HDR='def n($k): [range(0; .raw | length; 2) as $i | .raw[$i] | ascii_downcase | select(. == $k)] | length;'
once='n("x-content-type-options") == 1 and n("x-frame-options") == 1 and n("referrer-policy") == 1 and n("x-request-id") == 1 and n("cache-control") == 1'
wait_health_status() {
    local i
    for i in $(seq 1 60); do
        [ "$(docker inspect -f '{{.State.Health.Status}}' "$1")" = healthy ] && return 0
        sleep 1
    done
    return 1
}
exit_code() {
    timeout 60 docker wait "$1"
}

# ------------------------------------------------------- hardened deployment
# The flags documented in README.md "Hardened deployment"; the fixture container below runs with
# exactly these, so the gate proves the image works locked down.
HARDENED_FLAGS=(--read-only --cap-drop ALL --security-opt no-new-privileges --pids-limit 256
    --tmpfs "/run/nginx-nodejs:noexec,nosuid,nodev,uid=1000,gid=1000,mode=0700,size=128m"
    --tmpfs "/tmp:noexec,nosuid,nodev,uid=1000,gid=1000,mode=1777,size=64m")

# ---------------------------------------------------------- binary hardening
# Compiled here, not packaged, so the flags are asserted on the produced files. readelf is not in
# the image: copy the files out and read them on the host (GitHub's ubuntu runners have binutils).
command -v readelf >/dev/null || { echo "readelf (binutils) is required on the host" >&2; exit 2; }
elf_dir="$(mktemp -d)"
elf_source="$(docker create --label "$LABEL" "$IMAGE")"
nginx_modules=(ngx_http_brotli_filter_module ngx_http_brotli_static_module ngx_http_headers_more_filter_module)
docker cp "$elf_source:/usr/bin/fluent-bit" "$elf_dir/" >/dev/null
for module in "${nginx_modules[@]}"; do
    docker cp "$elf_source:/usr/lib/nginx/modules/$module.so" "$elf_dir/" >/dev/null
done
docker rm "$elf_source" >/dev/null
machine="$(readelf -hW "$elf_dir/fluent-bit" | sed -n 's/^ *Machine: *//p')"

# elf_hardened <file> <exe|so>: PIE (executables) or no text relocations (shared objects), full
# RELRO, non-executable stack, stack protector.
# Output is captured before grepping: under pipefail, `readelf | grep -q` fails on SIGPIPE.
elf_hardened() {
    local file="$1" kind="$2" header program dynamic symbols
    header="$(readelf -hW "$file")" && program="$(readelf -lW "$file")" \
        && dynamic="$(readelf -dW "$file")" && symbols="$(readelf -sW --dyn-syms "$file")" || return 1
    grep -q 'Program Headers:' <<<"$program" || return 1
    if [ "$kind" = exe ]; then
        grep -qE '^ *Type: +DYN \(Position-Independent Executable' <<<"$header" || return 1
    else
        grep -qE '^ *Type: +DYN \(Shared object' <<<"$header" || return 1
        ! grep -q 'TEXTREL' <<<"$dynamic" || return 1
    fi
    grep -q 'GNU_RELRO' <<<"$program" || return 1
    grep -qE 'BIND_NOW|FLAGS_1.*\bNOW\b' <<<"$dynamic" || return 1
    grep -qE 'GNU_STACK.* RW +' <<<"$program" || return 1
    grep -q '__stack_chk_fail' <<<"$symbols" || return 1
}
# elf_fortified <file>: fortified libc calls, i.e. __*_chk among the dynamic symbols. This shows
# that fortification was on (any level); it cannot tell _FORTIFY_SOURCE=1 from 3.
elf_fortified() {
    local symbols
    symbols="$(readelf -sW --dyn-syms "$1")" || return 1
    grep -qE ' __[a-z_0-9]+_chk(@| |$)' <<<"$symbols"
}
# elf_ibt <file>: the x86 feature note marks the file IBT-compatible (amd64 only).
elf_ibt() {
    local notes
    notes="$(readelf -nW "$1")" || return 1
    grep -E 'x86 feature' <<<"$notes" | grep -q 'IBT'
}
# elf_pac <file>: the AArch64 feature property marks the file PAC-compatible (arm64 only;
# -mbranch-protection=pac-ret). BTI is deliberately absent from Fluent Bit: its libco assembly
# has no landing pads, so a BTI note must fail the check rather than ship a binary that crashes.
elf_pac() {
    local notes
    notes="$(readelf -nW "$1")" || return 1
    grep -iE 'AArch64 feature' <<<"$notes" | grep -q 'PAC' && ! grep -iE 'AArch64 feature' <<<"$notes" | grep -q 'BTI'
}
check "fluent-bit: PIE, full RELRO, non-exec stack, stack protector" elf_hardened "$elf_dir/fluent-bit" exe
check "fluent-bit: fortified libc calls (__*_chk imports)" elf_fortified "$elf_dir/fluent-bit"
for module in "${nginx_modules[@]}"; do
    check "$module.so: no text relocations, full RELRO, non-exec stack, stack protector" elf_hardened "$elf_dir/$module.so" so
    # Fortification only shows as __*_chk imports when the compiler could not prove a size; a module
    # without any has nothing to observe, so only a module that imports them is asserted.
    module_symbols="$(readelf -sW --dyn-syms "$elf_dir/$module.so")"
    if grep -qE ' __[a-z_0-9]+_chk(@| |$)' <<<"$module_symbols"; then
        check "$module.so: fortified libc calls (__*_chk imports)" elf_fortified "$elf_dir/$module.so"
    else
        echo "skip - $module.so: no fortifiable libc imports to observe"
    fi
done
if grep -q 'X86-64' <<<"$machine"; then
    check "fluent-bit: IBT landing-pad note" elf_ibt "$elf_dir/fluent-bit"
elif grep -q 'AArch64' <<<"$machine"; then
    check "fluent-bit: PAC property note, no BTI" elf_pac "$elf_dir/fluent-bit"
fi

# --------------------------------------------------------------- fixture app
fixture="$(mktemp -d)"
public="$fixture/.output/public"
mkdir -p "$public/assets" "$public/images" "$public/docs" "$public/node_modules/pkg"
asset="$(for i in $(seq 1 80); do echo "export const value$i = 'nginx-nodejs compression fixture line $i';"; done)"
printf '%s\n' "$asset" > "$public/assets/app.0123abcd.js"
printf '/* precompressed sibling */\n' | gzip -9 > "$public/assets/app.0123abcd.js.gz"
printf '/* precompressed br sibling */\n' | docker run --rm -i --network none --label "$LABEL" --user "$(id -u):$(id -g)" --entrypoint node "$IMAGE" -e \
    "process.stdout.write(require('node:zlib').brotliCompressSync(require('node:fs').readFileSync(0)))" > "$public/assets/app.0123abcd.js.br"
printf '<svg xmlns="http://www.w3.org/2000/svg">%s</svg>\n' "$(printf '<rect width="1" height="1"/>%.0s' $(seq 1 40))" > "$public/images/logo.svg"
printf 'license text\n' > "$public/LICENSE"
printf '<!doctype html><title>docs</title>\n' > "$public/docs/index.html"
printf '{}\n' > "$public/assets/app.0123abcd.js.map"
# Symlinks: one to a root-owned file outside the root (must not be served), one to a file of the
# same owner inside it (may be). Root-owned links would be same-owner as /etc/passwd, so skip as root.
ln -s /etc/passwd "$public/leak.txt"
ln -s /etc/passwd "$public/assets/leak.js"
ln -s LICENSE "$public/license-link"
printf 'SECRET=1\n' > "$public/.env"
mkdir -p "$public/.well-known" "$public/src" "$public/cache"
printf 'Contact: mailto:security@example.com\n' > "$public/.well-known/security.txt"
printf 'SECRET=1\n' > "$public/.well-known/.secret"
printf 'static source\n' > "$public/src/main.ts"
printf 'static cache\n' > "$public/cache/entry.txt"
printf 'export default 1;\n' > "$public/module.mjs"
printf 'PK\n' > "$public/app.apk"
printf 'module.exports = 1;\n' > "$public/node_modules/pkg/index.js"
cat > "$fixture/server.mjs" <<'JS'
import { createServer } from 'node:http';
import v8 from 'node:v8';

// Next.js renames itself like this, which changes the process name the kernel reports.
process.title = 'next-server (v15.0.0)';
if (process.env.FIXTURE_IGNORE_SIGTERM) process.on('SIGTERM', () => {});
if (process.env.FIXTURE_LOG_SIGTERM) process.on('SIGTERM', () => { console.error('fixture handled SIGTERM'); process.exit(0); });
const chunk = Buffer.alloc(65536, 'x');
const port = Number(process.env.PORT);
let connections = 0;
const server = createServer((request, response) => {
  switch (request.url) {
    case '/env':
      response.writeHead(200);
      return response.end(JSON.stringify({ hostname: process.env.HOSTNAME ?? null }));
    case '/api/cache/status':
      response.writeHead(200);
      return response.end('app route');
    case '/big-header':
      response.writeHead(200, { 'X-Big': 'a'.repeat(8000) });
      return response.end('big');
    case '/custom-id':
      response.writeHead(418, { 'X-Request-ID': 'req_custom.not-hex' });
      return response.end('teapot');
    case '/stream':
      response.writeHead(200, { 'Content-Type': 'text/event-stream', 'X-Accel-Buffering': 'no' });
      response.write('data: first\n\n');
      return setTimeout(() => response.end(), 8000);
    case '/slow':
      return setTimeout(() => { response.writeHead(200); response.end('slow done'); }, 4000);
    case '/hang':
      return;
    case '/upload': {
      let size = 0;
      request.on('data', part => { size += part.length; });
      return request.on('end', () => { response.writeHead(200); response.end(String(size)); });
    }
    case '/download': {
      let left = 640;
      response.writeHead(200, { 'Content-Type': 'application/octet-stream' });
      const send = () => {
        while (left > 0) { left -= 1; if (!response.write(chunk)) return response.once('drain', send); }
        response.end();
      };
      return send();
    }
    case '/heap':
      response.writeHead(200);
      return response.end(String(v8.getHeapStatistics().heap_size_limit));
    case '/connections':
      response.writeHead(200);
      return response.end(String(connections));
    case '/node-options':
      response.writeHead(200);
      return response.end(JSON.stringify({ options: process.env.NODE_OPTIONS ?? null, appOptions: process.env.NODE_APP_OPTIONS ?? null }));
    case '/ready':
      response.writeHead(200);
      return response.end('ready');
    case '/echo':
      response.writeHead(200, { 'Content-Type': 'application/json', 'Content-Security-Policy': "default-src 'self'" });
      return response.end(JSON.stringify({ headers: request.headers, argv: process.argv.slice(2), cwd: process.cwd(), port }));
    case '/cached':
      response.writeHead(200, { 'Cache-Control': 'public, max-age=60' });
      return response.end('cached');
    case '/boom':
      response.writeHead(500, { 'Cache-Control': 'public, max-age=60' });
      return response.end('boom');
    case '/leak':
      console.log(JSON.stringify({ event: 'http_request', requestId: '0123456789abcdef0123', method: 'GET', status: 200, durationMs: 1, token: 'CANARY_JSON_FIELD' }));
      console.log(JSON.stringify({ event: 'unknown_event', secret: 'CANARY_UNKNOWN_EVENT' }));
      console.error('db password="CANARY_QUOTED" rest of line');
      console.error('Authorization: Bearer CANARY_BEARER');
      console.error('Authorization: Token CANARY_AUTH_TOKEN');
      console.error('Cookie: theme=dark; session=CANARY_COOKIE');
      console.error('passwd=CANARY_PASSWD');
      console.error('connect postgres://app:pa/CANARY_SLASH@db/x failed');
      response.writeHead(200);
      return response.end('ok');
    case '/exit':
      response.writeHead(200);
      response.end('bye');
      return setTimeout(() => process.exit(3), 50);
    default:
      response.writeHead(404);
      return response.end('not found');
  }
});
server.on('connection', () => { connections += 1; });
server.on('upgrade', (request, socket) => {
  socket.on('error', () => {});
  if (request.url === '/hold') return socket.write('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n');
  socket.end('HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nupgraded');
});
server.listen(port, process.env.HOST);
JS
cat > "$fixture/marker.cjs" <<'JS'
require('node:fs').appendFileSync('/tmp/markers', `${process.argv[1] ?? '-e'}\n`);
JS
cat > "$fixture/filters.json" <<'JSON'
[{"name":"modify","add":"application fixture","rename":"durationMs duration_ms"}]
JSON
cat > "$fixture/loki.cjs" <<'JS'
const { createServer } = require('node:http');
const { appendFileSync } = require('node:fs');
createServer((request, response) => {
  const chunks = [];
  request.on('data', chunk => chunks.push(chunk));
  request.on('end', () => {
    appendFileSync('/tmp/loki.jsonl', JSON.stringify({ url: request.url, headers: request.headers, body: Buffer.concat(chunks).toString('utf8') }) + '\n');
    response.writeHead(204);
    response.end();
  });
}).listen(3100, '127.0.0.1');
JS
chmod -R a+rX "$fixture"

# ------------------------------------------------------------ smoke subset
if [ "$TESTS" = smoke ]; then
    smoke="$(docker run -d --init --network none --label "$LABEL" --stop-timeout 45 "${HARDENED_FLAGS[@]}" \
        --tmpfs /var/lib/nginx-nodejs:uid=1000,gid=1000,mode=0700 -v "$fixture:/fixture:ro" \
        -e APP_DIR=/fixture -e STATIC_ROOT=/fixture/.output/public -e NODE_PORT=3007 -e NODE_HEALTH_PATH=/ready \
        -e LOKI_ENABLED=1 -e LOKI_HOST=127.0.0.1 -e LOKI_PORT=3100 \
        "$IMAGE" node /fixture/server.mjs)"
    docker exec -d "$smoke" node /fixture/loki.cjs
    check "smoke: the stack starts and answers" wait_ready "$smoke"
    check "smoke: runs as UID/GID 1000" sh -c "[ \"\$(docker exec $smoke id -u):\$(docker exec $smoke id -g)\" = 1000:1000 ]"
    [ -z "$NODE_MAJOR" ] || check "smoke: node is major $NODE_MAJOR" node_major_is
    expect "smoke: proxied request" "$smoke" '.status == 200 and (.body | fromjson | .port == 3007)' GET /echo
    expect "smoke: static file" "$smoke" '.status == 200 and .body == "license text\n"' GET /LICENSE
    expect "smoke: runtime brotli" "$smoke" '.headers["content-encoding"] == "br" and (.decoded | contains("<svg"))' GET /images/logo.svg '{"Accept-Encoding":"br"}'
    expect "smoke: precompressed .br sibling" "$smoke" '.headers["content-encoding"] == "br" and .decoded == "/* precompressed br sibling */\n"' GET /assets/app.0123abcd.js '{"Accept-Encoding":"br"}'
    expect "smoke: .mjs type" "$smoke" '.headers["content-type"] == "application/javascript; charset=utf-8"' GET /module.mjs
    expect "smoke: .apk type" "$smoke" '.headers["content-type"] == "application/vnd.android.package-archive"' GET /app.apk
    probe "$smoke" GET /leak >/dev/null || not_ok "smoke: leak route answers"
    check "smoke: Fluent Bit delivers to Loki" wait_loki "$smoke"
    stored="$(docker exec "$smoke" sh -c 'cat /tmp/loki.jsonl /var/lib/nginx-nodejs/logs/*/current')"
    check "smoke: no secret canary in persisted logs or Loki" sh -c '! grep -q CANARY' <<<"$stored"
    docker stop -t 45 "$smoke" >/dev/null
    check "smoke: stops with status 0" test "$(exit_code "$smoke")" = 0
    finish
    exit
fi

# ------------------------------------------------------------------- scrubber
check "scrubber: ordinary words and host:port URLs are kept" \
    docker run --rm --init --network none --label "$LABEL" --entrypoint /usr/bin/timeout "$IMAGE" 20 node --input-type=module -e "
import { scrub } from '/etc/nginx-nodejs/scrub.mjs';
const lines = ['keyboard layout loaded, session expired for the compass at http://cdn:8080/img@2x and http://host/@scope/pkg',
  'at Session.run (/app/session.js:12:3)', 'session: 5 active'];
process.exit(lines.every(line => scrub(line) === line) ? 0 : 1);"
check "scrubber: header values, extra secret names and URL passwords are removed" \
    docker run --rm --init --network none --label "$LABEL" --entrypoint /usr/bin/timeout "$IMAGE" 20 node --input-type=module -e "
import { scrub } from '/etc/nginx-nodejs/scrub.mjs';
const lines = ['Authorization: Token CANARY', 'Proxy-Authorization: Digest a=1, response=CANARY', 'Cookie: theme=dark; sid=CANARY', 'Set-Cookie: a=1, b=CANARY; Path=/',
  '{\"authorization\":\"Token CANARY\"}', 'passwd=CANARY', 'pwd: CANARY', 'session=CANARY', 'session: \\'CANARY\\'', '{\"session\":\"CANARY\"}', 'sessionId: CANARY', 'PHP_SESSION_ID=CANARY', 'db_credential=CANARY', 'x://u:pa/CANARY@db/x', 'x://u:p@CANARY@cache:6379', 'x://u:p?CANARY@db', 'x://me@example.com:CANARY@db'];
process.exit(lines.some(line => scrub(line).includes('CANARY')) ? 1 : 0);"
check "scrubber: hostile lines are handled quickly" \
    docker run --rm --init --network none --label "$LABEL" --entrypoint /usr/bin/timeout "$IMAGE" 20 node --input-type=module -e "
import { scrub } from '/etc/nginx-nodejs/scrub.mjs';
const start = performance.now();
for (const unit of ['a.', 'key.', 'session-', '//a:', '//', 'cookie', 'a@']) scrub(unit.repeat(2048));
process.exit(performance.now() - start < 1000 ? 0 : 1);"

# ------------------------------------------------------------------ demo app
demo="$(docker run -d --init --network none --label "$LABEL" --stop-timeout 45 "$IMAGE")"
check "demo: healthcheck passes" wait_healthy "$demo"
check "runs as UID/GID 1000" sh -c "[ \"\$(docker exec $demo id -u):\$(docker exec $demo id -g)\" = 1000:1000 ]"
[ -z "$NODE_MAJOR" ] || check "node is major $NODE_MAJOR" node_major_is
check "no setuid/setgid files" sh -c "[ -z \"\$(docker exec $demo find / -xdev -perm /6000 -type f)\" ]"
busybox_net_applets="$(sed -n 's/^ARG BUSYBOX_NET_APPLETS="\(.*\)"$/\1/p' "$(dirname "$0")/Dockerfile")"
[ -n "$busybox_net_applets" ] || { echo "BUSYBOX_NET_APPLETS not found in the Dockerfile" >&2; exit 2; }
net_applets="$(docker exec "$demo" sh -c 'for applet in $1; do for dir in /bin /sbin /usr/bin /usr/sbin; do if [ -e "$dir/$applet" ] || [ -L "$dir/$applet" ]; then echo "$dir/$applet"; fi; done; done' sh "$busybox_net_applets")"
check "busybox network applets are pruned${net_applets:+ (still present: $net_applets)}" test -z "$net_applets"
check "wget and nc are not available" sh -c "! docker exec $demo sh -c 'command -v wget || command -v nc'"
expect "demo: Node answers /" "$demo" '.status == 200 and (.body | startswith("nginx-nodejs is running")) and .headers["cache-control"] == "no-store" and (.headers["x-request-id"] | length > 0)' GET /
expect "demo: static file from STATIC_ROOT" "$demo" '.status == 200 and .headers["cache-control"] == "public, max-age=0"' GET /demo.txt
docker restart -t 45 "$demo" >/dev/null
check "restart without a runtime tmpfs comes back healthy" wait_healthy "$demo"
docker rm -f "$demo" >/dev/null

docker volume create --label "$LABEL" "nginx-nodejs-tests-$$" >/dev/null
app="$(docker run -d --init --network none --label "$LABEL" --stop-timeout 45 "${HARDENED_FLAGS[@]}" \
    -v "nginx-nodejs-tests-$$:/var/lib/nginx-nodejs" \
    -v "$fixture:/fixture:ro" \
    -e APP_DIR=/fixture -e STATIC_ROOT=/fixture/.output/public \
    -e NODE_PORT=3007 -e NODE_HEALTH_PATH=/ready -e PUBLIC_SCHEME=https \
    -e LOG_SERVICE=fixture-app -e APP_ENV=ci \
    -e FLUENT_BIT_FILTERS_FILE=/fixture/filters.json \
    -e LOKI_ENABLED=1 -e LOKI_HOST=127.0.0.1 -e LOKI_PORT=3100 \
    -e 'LOKI_BEARER_TOKEN=literal${HOME}token' -e LOKI_TENANT_ID=tenant-ci \
    "$IMAGE" node /fixture/server.mjs '$HOME' 'two words')"
docker exec -d "$app" node /fixture/loki.cjs
check "hardened run flags: healthcheck passes with collector enabled and an app that renames itself" wait_healthy "$app"
expect "Next.js HOSTNAME is loopback when the user set none" "$app" '.body | fromjson | .hostname == "127.0.0.1"' GET /env
expect ".mjs is served as JavaScript" "$app" '.headers["content-type"] == "application/javascript; charset=utf-8"' GET /module.mjs
expect ".apk has the Android package type" "$app" '.headers["content-type"] == "application/vnd.android.package-archive"' GET /app.apk
expect "/.well-known/ static file is served" "$app" '.status == 200 and (.body | startswith("Contact:"))' GET /.well-known/security.txt
expect "/.well-known/ without a file reaches Node" "$app" '.status == 404 and .body == "not found"' GET /.well-known/acme-challenge/token
for path in /.well-known/.secret /.well-known /docs/.well-known/security.txt /assets/src/x.js /node_modules/pkg/index.js \
    /nl%0a/.env /.well-known/%0a/.env /assets/%0a/src/x.js; do
    expect "blocked by Nginx: $path" "$app" '.status == 404 and .body != "not found"' GET "$path"
done
expect "application route with a cache segment reaches Node" "$app" '.status == 200 and .body == "app route"' GET /api/cache/status
expect "static file under src/ is not served (Node answers)" "$app" '.status == 404 and .body == "not found"' GET /src/main.ts
expect "static file under cache/ is not served (Node answers)" "$app" '.status == 404 and .body == "not found"' GET /cache/entry.txt
expect "8 KB response header passes" "$app" '.status == 200 and (.headers["x-big"] | length) == 8000' GET /big-header
expect "non-hex application request ID is returned" "$app" '.status == 418 and .headers["x-request-id"] == "req_custom.not-hex"' GET /custom-id
expect "default body limit rejects more than 51 MiB" "$app" '.status == 413' POST /upload '{"Content-Length":"53477377"}'
check "X-Accel-Buffering: no streams the first event at once" docker exec "$app" node -e "
require('node:http').get({ host: '127.0.0.1', port: 8080, path: '/stream', timeout: 4000 }, response => {
  response.once('data', part => process.exit(String(part).includes('first') ? 0 : 1));
}).on('timeout', () => process.exit(1)).on('error', () => process.exit(1));"

expect "custom argv is passed literally, cwd is APP_DIR, port is NODE_PORT" "$app" \
    '.status == 200 and (.body | fromjson | .argv == ["$HOME", "two words"] and .cwd == "/fixture" and .port == 3007)' GET /echo
expect "forged X-Forwarded-For replaced, PUBLIC_SCHEME forwarded" "$app" \
    '.body | fromjson | .headers["x-forwarded-for"] == "127.0.0.1" and .headers["x-forwarded-proto"] == "https"' \
    GET /echo '{"X-Forwarded-For":"203.0.113.9","X-Forwarded-Proto":"http"}'
expect "security headers added, application CSP kept" "$app" \
    '.headers["x-content-type-options"] == "nosniff" and .headers["x-frame-options"] == "SAMEORIGIN" and .headers["referrer-policy"] == "strict-origin-when-cross-origin" and .headers["content-security-policy"] == "default-src '"'self'"'"' GET /echo
expect "upstream Cache-Control kept" "$app" '.headers["cache-control"] == "public, max-age=60"' GET /cached
expect "error responses are no-store" "$app" '.status == 500 and .headers["cache-control"] == "no-store"' GET /boom
expect "/assets/ is immutable" "$app" '.status == 200 and .headers["cache-control"] == "public, max-age=31536000, immutable"' GET /assets/app.0123abcd.js
expect "other static files revalidate" "$app" '.status == 200 and .headers["cache-control"] == "public, max-age=0"' GET /images/logo.svg
expect "extensionless static file served before Node" "$app" '.status == 200 and .body == "license text\n"' GET /LICENSE
expect "directory index.html" "$app" '.status == 200 and (.body | contains("<title>docs</title>"))' GET /docs/
expect "missing static asset is 404, not Node" "$app" '.status == 404 and .body != "not found"' GET /assets/missing.js
expect "runtime brotli" "$app" '.headers["content-encoding"] == "br" and (.decoded | contains("<svg"))' GET /images/logo.svg '{"Accept-Encoding":"br"}'
expect "runtime gzip" "$app" '.headers["content-encoding"] == "gzip" and (.decoded | contains("<svg"))' GET /images/logo.svg '{"Accept-Encoding":"gzip"}'
expect "precompressed .gz sibling preferred" "$app" '.headers["content-encoding"] == "gzip" and .decoded == "/* precompressed sibling */\n"' GET /assets/app.0123abcd.js '{"Accept-Encoding":"gzip"}'
expect "byte range" "$app" '.status == 206 and .body == "license"' GET /LICENSE '{"Range":"bytes=0-6"}'
expect "precompressed .br sibling preferred" "$app" '.headers["content-encoding"] == "br" and .decoded == "/* precompressed br sibling */\n"' GET /assets/app.0123abcd.js '{"Accept-Encoding":"br"}'
expect "byte range on a precompressed .gz sibling" "$app" '.status == 206 and .headers["content-encoding"] == "gzip" and (.headers["content-range"] | startswith("bytes 0-4/"))' GET /assets/app.0123abcd.js '{"Accept-Encoding":"gzip","Range":"bytes=0-4"}'
expect "byte range on a precompressed .br sibling" "$app" '.status == 206 and .headers["content-encoding"] == "br" and (.headers["content-range"] | startswith("bytes 0-4/"))' GET /assets/app.0123abcd.js '{"Accept-Encoding":"br","Range":"bytes=0-4"}'
expect "unsatisfiable range on a .br sibling is a plain 416" "$app" '.status == 416 and (.headers["content-encoding"] == null)' GET /assets/app.0123abcd.js '{"Accept-Encoding":"br","Range":"bytes=99999-"}'
expect "multi-range request is served whole (max_ranges 1), not as multipart" "$app" '.status == 200 and .body == "license text\n" and .headers["content-type"] == "application/octet-stream"' GET /LICENSE '{"Range":"bytes=0-1,3-4"}'
expect "Range request still falls back to Node" "$app" '.status == 200 and (.body | fromjson | .port == 3007)' GET /echo '{"Range":"bytes=0-9"}'
expect "container health route answers on loopback" "$app" '.status == 200' GET /__container_health
expect "container health route refuses another peer address" "$app" '.status == 404' GET /__container_health '{}' 127.0.0.2
expect "each header once on a static 200" "$app" "$HDR"' .status == 200 and '"$once"' and .headers["cache-control"] == "public, max-age=31536000, immutable" and .headers["x-content-type-options"] == "nosniff"' GET /assets/app.0123abcd.js
expect "each header once on an unsatisfiable static range (416), Cache-Control no-store" "$app" "$HDR"' .status == 416 and '"$once"' and .headers["cache-control"] == "no-store" and .headers["x-content-type-options"] == "nosniff" and .headers["x-frame-options"] == "SAMEORIGIN" and .headers["referrer-policy"] == "strict-origin-when-cross-origin"' GET /assets/app.0123abcd.js '{"Range":"bytes=99999-"}'
expect "each header once on a 416 for a non-asset static file" "$app" "$HDR"' .status == 416 and '"$once"' and .headers["cache-control"] == "no-store"' GET /LICENSE '{"Range":"bytes=99999-"}'
expect "each header once on a 206 static response" "$app" "$HDR"' .status == 206 and '"$once"' and .headers["cache-control"] == "public, max-age=31536000, immutable"' GET /assets/app.0123abcd.js '{"Range":"bytes=0-4"}'
expect "each header once on a static 404" "$app" "$HDR"' .status == 404 and '"$once"' and .headers["cache-control"] == "no-store"' GET /assets/missing.js
expect "each header once on a Node response" "$app" "$HDR"' .status == 200 and '"$once"' and .headers["cache-control"] == "public, max-age=60"' GET /cached
expect "each header once on a Node error" "$app" "$HDR"' .status == 500 and '"$once"' and .headers["cache-control"] == "no-store"' GET /boom
if [ "$(id -u)" != 0 ]; then
    expect "symlink out of STATIC_ROOT is not served (served by Node as 404)" "$app" '.status == 404 and (.body | contains("root:") | not)' GET /leak.txt
    expect "symlink out of STATIC_ROOT under /assets/ is 404" "$app" '.status == 404 and (.body | contains("root:") | not)' GET /assets/leak.js
fi
expect "symlink to a file of the same owner inside the root is served" "$app" '.status == 200 and .body == "license text\n"' GET /license-link
check "WebSocket upgrade passes through" websocket "$app" /ws
before="$(probe "$app" GET /connections | jq -r .body)"
for i in $(seq 1 30); do probe "$app" GET /ready >/dev/null; done
after="$(probe "$app" GET /connections | jq -r .body)"
check "upstream connections are reused (30 requests opened $((after - before)))" test "$((after - before))" -le 6
etag="$(probe "$app" GET /LICENSE | jq -r '.headers.etag')" || etag=""
expect "conditional request returns 304" "$app" '.status == 304' GET /LICENSE "{\"If-None-Match\":$(jq -Rn --arg e "$etag" '$e')}"
for path in /.env /node_modules/pkg/index.js /assets/app.0123abcd.js.map /assets/app.0123abcd.js.gz; do
    expect "blocked: $path" "$app" '.status == 404' GET "$path"
done

probe "$app" GET /leak >/dev/null || not_ok "leak route answers"
found=0
for i in $(seq 1 30); do
    if docker exec "$app" sh -c 'grep -q fixture-app /tmp/loki.jsonl 2>/dev/null && grep -q 0123456789abcdef0123 /tmp/loki.jsonl'; then found=1; break; fi
    sleep 1
done
check "Loki receives the application event" test "$found" = 1
loki="$(docker exec "$app" cat /tmp/loki.jsonl 2>/dev/null || true)"
check "Loki: literal bearer token, tenant header" jq -se 'any(.[]; .headers.authorization == "Bearer literal${HOME}token" and .headers["x-scope-orgid"] == "tenant-ci")' <<<"$loki"
check "Loki: service/environment labels and mounted filters applied" jq -se '[.[] | .body | fromjson | .streams[]] | any(.stream.service == "fixture-app" and .stream.environment == "ci" and any(.values[]; .[1] | fromjson | .application == "fixture" and has("duration_ms")))' <<<"$loki"
stored="$(docker exec "$app" sh -c 'cat /var/lib/nginx-nodejs/logs/*/current')"
check "persisted logs contain the request" grep -q 0123456789abcdef0123 <<<"$stored"
check "access event of a request with a non-hex ID is kept, without the ID" \
    jq -Rse '[split("\n")[] | fromjson? | select(.event == "nginx_request" and .status == 418)] | length == 1 and (.[0] | has("requestId") | not)' <<<"$stored"
check "no secret canary in persisted logs or Loki" sh -c '! grep -q CANARY' <<<"$stored$loki"

probe "$app" GET /exit >/dev/null || true
check "Node exit stops the container with status 1" test "$(exit_code "$app")" = 1

# ------------------------------------------------------- resource limits
# Container limits: 2 CPUs give 2 workers, 512 MB give a heap near 75% of what is left after the allowance.
limited="$(docker run -d --init --network none --label "$LABEL" --stop-timeout 45 --cpus 2 --memory 512m --read-only --hostname app-host \
    --tmpfs /run/nginx-nodejs:uid=1000,gid=1000,mode=0700 --tmpfs /tmp:uid=1000,gid=1000,mode=1777 \
    --tmpfs /var/lib/nginx-nodejs:uid=1000,gid=1000,mode=0700 -v "$fixture:/fixture:ro" \
    -e APP_DIR=/fixture -e STATIC_ROOT=/fixture/.output/public -e NODE_PORT=3007 -e NODE_HEALTH_PATH=/ready \
    "$IMAGE" node /fixture/server.mjs)"
check "limited: healthcheck passes" wait_healthy "$limited"
expect "limited: a --hostname value is not passed to the app as HOSTNAME" "$limited" '.body | fromjson | .hostname == "127.0.0.1"' GET /env
workers() { docker exec "$1" ps -o args | grep -c 'nginx: worker'; }
check "limited: --cpus 2 gives 2 Nginx workers" test "$(workers "$limited")" = 2
expect "limited: --memory 512m caps the app heap" "$limited" '(.body | tonumber) > 250000000 and (.body | tonumber) < 330000000' GET /heap
docker rm -f "$limited" >/dev/null
override="$(docker run -d --init --network none --label "$LABEL" --stop-timeout 45 --cpus 2 --memory 512m --read-only \
    --tmpfs /run/nginx-nodejs:uid=1000,gid=1000,mode=0700 --tmpfs /tmp:uid=1000,gid=1000,mode=1777 \
    --tmpfs /var/lib/nginx-nodejs:uid=1000,gid=1000,mode=0700 -v "$fixture:/fixture:ro" \
    -e APP_DIR=/fixture -e STATIC_ROOT=/fixture/.output/public -e NODE_PORT=3007 -e NODE_HEALTH_PATH=/ready \
    -e NGINX_WORKER_PROCESSES=3 -e NODE_MAX_OLD_SPACE_SIZE=96 -e HOSTNAME=0.0.0.0 -e NGINX_CLIENT_MAX_BODY_SIZE=1m \
    "$IMAGE" node /fixture/server.mjs)"
check "override: healthcheck passes" wait_healthy "$override"
expect "override: an explicit HOSTNAME is kept" "$override" '.body | fromjson | .hostname == "0.0.0.0"' GET /env
expect "override: NGINX_CLIENT_MAX_BODY_SIZE=1m rejects a larger body" "$override" '.status == 413' POST /upload '{"Content-Length":"2097152"}'
check "override: NGINX_WORKER_PROCESSES=3 gives 3 workers" test "$(workers "$override")" = 3
expect "override: NODE_MAX_OLD_SPACE_SIZE=96 caps the app heap" "$override" '(.body | tonumber) > 90000000 and (.body | tonumber) < 160000000' GET /heap
docker rm -f "$override" >/dev/null

# Node accepts underscores in option names; a heap flag in either spelling, from NODE_OPTIONS or the
# command, must win over the derived one (512 MB would otherwise give about 264 MB).
heap_variants=("underscore NODE_OPTIONS|-e NODE_OPTIONS=--max_old_space_size=96|node /fixture/server.mjs"
    "mixed NODE_OPTIONS|-e NODE_OPTIONS=--max-old_space-size=96|node /fixture/server.mjs"
    "underscore command flag||node --max_old_space_size=96 /fixture/server.mjs")
for variant in "${heap_variants[@]}"; do
    IFS='|' read -r label env_args command <<<"$variant"
    # shellcheck disable=SC2086
    heap_app="$(docker run -d --init --network none --label "$LABEL" --stop-timeout 45 --cpus 2 --memory 512m --read-only \
        --tmpfs /run/nginx-nodejs:uid=1000,gid=1000,mode=0700 --tmpfs /tmp:uid=1000,gid=1000,mode=1777 \
        --tmpfs /var/lib/nginx-nodejs:uid=1000,gid=1000,mode=0700 -v "$fixture:/fixture:ro" \
        -e APP_DIR=/fixture -e STATIC_ROOT=/fixture/.output/public -e NODE_PORT=3007 -e NODE_HEALTH_PATH=/ready \
        $env_args "$IMAGE" $command)"
    check "heap flag ($label): healthcheck passes" wait_healthy "$heap_app"
    expect "heap flag ($label): the user's 96 MB wins over the derived value" "$heap_app" '(.body | tonumber) > 90000000 and (.body | tonumber) < 160000000' GET /heap
    docker rm -f "$heap_app" >/dev/null
done

# NODE_OPTIONS (for example an APM --require) belongs to the app process only: the supervisor, the
# helper Node processes and the image HEALTHCHECK must not load it. marker.cjs logs every process it loads in.
options_app="$(docker run -d --init --network none --label "$LABEL" --stop-timeout 45 "${HARDENED_FLAGS[@]}" \
    --tmpfs /var/lib/nginx-nodejs:uid=1000,gid=1000,mode=0700 --health-interval 2s --health-start-interval 1s \
    -v "$fixture:/fixture:ro" -e APP_DIR=/fixture -e STATIC_ROOT=/fixture/.output/public \
    -e NODE_PORT=3007 -e NODE_HEALTH_PATH=/ready -e LOKI_ENABLED=0 \
    -e INGRESS_TRUSTED_IPS=127.0.0.2 -e 'NODE_OPTIONS=--require /fixture/marker.cjs' \
    "$IMAGE" node /fixture/server.mjs)"
check "NODE_OPTIONS: container becomes healthy through the image HEALTHCHECK" wait_health_status "$options_app"
sleep 3
markers="$(docker exec "$options_app" cat /tmp/markers 2>/dev/null || true)"
check "NODE_OPTIONS: the app process loads it" grep -qx /fixture/server.mjs <<<"$markers"
check "NODE_OPTIONS: no helper or HEALTHCHECK process loads it${markers:+ (loaded by: $(tr '\n' ' ' <<<"$markers"))}" \
    bash -c '! grep -E "/etc/nginx-nodejs/" <<<"$1"' bash "$markers"
expect "NODE_OPTIONS: the app gets the user's value and no internal variable" "$options_app" \
    '.body | fromjson | .options == "--require /fixture/marker.cjs" and .appOptions == null' GET /node-options
# Trusting 127.0.0.2 as ingress lets it name the client with X-Forwarded-For; /__container_health must
# still judge the TCP peer, so a forged 127.0.0.1 from that peer does not open it.
expect "container health route: loopback peer still answers" "$options_app" '.status == 200' GET /__container_health
expect "container health route: trusted ingress peer forging X-Forwarded-For 127.0.0.1 gets 404" "$options_app" \
    '.status == 404' GET /__container_health '{"X-Forwarded-For":"127.0.0.1"}' 127.0.0.2
forged='"X-Forwarded-Host":"evil.example","X-Forwarded-Port":"1","X-Real-IP":"198.51.100.7","Forwarded":"for=198.51.100.7;host=evil.example"'
expect "untrusted peer: forwarded host, port, real IP and Forwarded are replaced or removed" "$options_app" \
    '.body | fromjson | .headers | ."x-forwarded-host" == "127.0.0.1:8080" and ."x-forwarded-port" == null and ."x-real-ip" == "127.0.0.1" and .forwarded == null' \
    GET /echo "{$forged}"
expect "trusted ingress: its forwarded host and port are kept, the client address is its X-Forwarded-For" "$options_app" \
    '.body | fromjson | .headers | ."x-forwarded-host" == "public.example" and ."x-forwarded-port" == "443" and ."x-real-ip" == "203.0.113.9" and ."x-forwarded-for" == "203.0.113.9" and .forwarded == null' \
    GET /echo '{"X-Forwarded-For":"203.0.113.9","X-Forwarded-Host":"public.example","X-Forwarded-Port":"443","Forwarded":"for=1.2.3.4"}' 127.0.0.2
expect "trusted ingress without X-Forwarded-Host: Host is used" "$options_app" \
    '.body | fromjson | .headers."x-forwarded-host" == "public.example"' GET /echo '{"Host":"public.example"}' 127.0.0.2
docker rm -f "$options_app" >/dev/null

# --------------------------------------------------------------- dev mode
dev="$(docker run -d --init --network none --label "$LABEL" --stop-timeout 45 "${HARDENED_FLAGS[@]}" \
    --tmpfs /var/lib/nginx-nodejs:uid=1000,gid=1000,mode=0700 -v "$fixture:/fixture:ro" \
    -e APP_DIR=/fixture -e STATIC_ROOT=/fixture/.output/public -e NODE_PORT=3007 -e NODE_HEALTH_PATH=/ready \
    -e RUNTIME_MODE=dev "$IMAGE" node /fixture/server.mjs)"
check "dev: healthcheck passes" wait_healthy "$dev"
for path in /src/main.ts /node_modules/.vite/deps/vue.js.map /.env /dist/x.br /LICENSE; do
    expect "dev: $path reaches the app" "$dev" '.status == 404 and .body == "not found"' GET "$path"
done
check "dev: WebSocket upgrade (HMR) passes through" websocket "$dev" '/?token=hmr'
docker rm -f "$dev" >/dev/null

# ------------------------------------------- slow clients under a memory limit
# Ten downloads nobody reads and ten 50 MB uploads that stall, with no swap to fall back on.
bounded="$(docker run -d --init --network none --label "$LABEL" --stop-timeout 45 --memory 512m --memory-swap 512m "${HARDENED_FLAGS[@]}" \
    --tmpfs /var/lib/nginx-nodejs:uid=1000,gid=1000,mode=0700 -v "$fixture:/fixture:ro" \
    -e APP_DIR=/fixture -e STATIC_ROOT=/fixture/.output/public -e NODE_PORT=3007 -e NODE_HEALTH_PATH=/ready \
    "$IMAGE" node /fixture/server.mjs)"
check "bounded: healthcheck passes" wait_healthy "$bounded"
# Used space of the runtime tmpfs in MB, unlinked temporary files included.
run_used() { docker exec "$bounded" df -Pk /run/nginx-nodejs | awk 'NR == 2 { print int($3 / 1024) }'; }
client() {
    docker run -d --init --network "container:$bounded" --label "$LABEL" --entrypoint node "$IMAGE" -e "$1"
}
downloads="$(client "
const http = require('node:http');
const responses = [];
let open = 10;
let complete = 0;
for (let i = 0; i < 10; i++) {
  http.get({ host: '127.0.0.1', port: 8080, path: '/download', agent: false }, response => {
    let size = 0;
    response.on('data', part => { size += part.length; });
    response.on('error', () => {});
    response.on('close', () => { if (size === 41943040) complete += 1; if (--open === 0) console.log('complete ' + complete); });
    response.pause();
    if (responses.push(response) === 10) setTimeout(() => console.log('waiting'), 5000);
  });
}
process.on('SIGUSR2', () => { for (const response of responses) response.resume(); });
setInterval(() => {}, 1000);")"
check "bounded: unread downloads are under way" wait_log "$downloads" waiting
used="$(run_used)"
check "bounded: unread downloads are not spooled to the tmpfs (${used} MB used)" test "$used" -le 4
docker kill --signal USR2 "$downloads" >/dev/null
check "bounded: ten 40 MB downloads left unread for a while still arrive complete" wait_log "$downloads" 'complete 10'
docker rm -f "$downloads" >/dev/null
# One after another: the first two are held whole, the rest meet a full tmpfs.
uploads="$(client "
const net = require('node:net');
const part = Buffer.alloc(1048576, 'u');
const open = index => {
  if (index === 10) return console.log('stalled');
  let sent = 0;
  let done = false;
  const next = () => { if (!done) { done = true; setTimeout(open, 500, index + 1); } };
  const socket = net.connect(8080, '127.0.0.1', () => {
    socket.write('POST /upload HTTP/1.1\r\nHost: x\r\nContent-Length: 52428800\r\n\r\n');
    const send = () => {
      while (sent < 49) { sent += 1; if (!socket.write(part)) return socket.once('drain', send); }
      socket.write('', next);
    };
    send();
  });
  socket.on('data', next);
  socket.on('error', next);
  socket.on('close', next);
};
open(0);
setInterval(() => {}, 1000);")"
check "bounded: ten stalled 50 MB uploads are in place" wait_log "$uploads" stalled
sleep 3
used="$(run_used)"
check "bounded: stalled uploads are held on the tmpfs, within its size (${used} MB used)" \
    sh -c "[ $used -ge 90 ] && [ $used -le 128 ]"
check "bounded: no process was OOM-killed" docker exec "$bounded" grep -qx 'oom_kill 0' /sys/fs/cgroup/memory.events
check "bounded: still healthy with the tmpfs full" wait_healthy "$bounded"
docker rm -f "$uploads" >/dev/null
sleep 2
check "bounded: an upload succeeds once the stalled ones are gone" docker exec "$bounded" node -e "
fetch('http://127.0.0.1:8080/upload', { method: 'POST', body: Buffer.alloc(10485760) })
  .then(response => response.text()).then(size => process.exit(size === '10485760' ? 0 : 1), () => process.exit(1));"
docker rm -f "$bounded" >/dev/null

# --------------------------------------------------------------- shutdown
stopping_app() {
    docker run -d --init --network none --label "$LABEL" --stop-timeout 45 "${HARDENED_FLAGS[@]}" \
        --tmpfs /var/lib/nginx-nodejs:uid=1000,gid=1000,mode=0700 -v "$fixture:/fixture:ro" \
        -e APP_DIR=/fixture -e STATIC_ROOT=/fixture/.output/public -e NODE_PORT=3007 -e NODE_HEALTH_PATH=/ready \
        "$@" "$IMAGE" node /fixture/server.mjs
}
# A request in flight (the fixture does not handle SIGTERM), then a new connection while draining.
in_flight() {
    docker run -d --init --network "container:$1" --label "$LABEL" --entrypoint node "$IMAGE" -e "
const http = require('node:http');
const get = path => new Promise(resolve => {
  http.get({ host: '127.0.0.1', port: 8080, path, agent: false }, response => {
    let body = '';
    response.on('data', part => { body += part; });
    response.on('end', () => resolve(response.statusCode + ' ' + body));
  }).on('error', error => resolve(error.code));
});
const first = get('$2');
setTimeout(() => console.log('sent'), 500);
setTimeout(async () => console.log('new ' + await get('/ready')), 2500);
first.then(result => console.log('first ' + result));"
}
draining="$(stopping_app)"
check "shutdown: healthcheck passes" wait_healthy "$draining"
inflight="$(in_flight "$draining" /slow)"
wait_log "$inflight" sent || not_ok "shutdown: request sent"
docker stop -t 45 "$draining" >/dev/null
docker wait "$inflight" >/dev/null
result="$(docker logs "$inflight" 2>&1)"
check "shutdown: the request in flight completes" grep -qx 'first 200 slow done' <<<"$result"
check "shutdown: new connections are refused while draining" grep -qx 'new ECONNREFUSED' <<<"$result"
check "shutdown: stops with status 0" test "$(exit_code "$draining")" = 0
docker rm -f "$inflight" "$draining" >/dev/null

stubborn="$(stopping_app -e FIXTURE_IGNORE_SIGTERM=1)"
check "shutdown, stubborn app: healthcheck passes" wait_healthy "$stubborn"
inflight="$(in_flight "$stubborn" /hang)"
wait_log "$inflight" sent || not_ok "shutdown, stubborn app: request sent"
started="$(date +%s)"
docker stop -t 45 "$stubborn" >/dev/null
took=$(($(date +%s) - started))
check "shutdown: a hung request and an app ignoring SIGTERM still stop in time (${took} s)" test "$took" -lt 40
check "shutdown, stubborn app: stops with status 0" test "$(exit_code "$stubborn")" = 0
docker rm -f "$inflight" "$stubborn" >/dev/null

# Docker's default stop timeout (10 s) with a WebSocket open, for an app that handles SIGTERM.
held="$(stopping_app -e FIXTURE_LOG_SIGTERM=1)"
check "shutdown, open WebSocket: healthcheck passes" wait_healthy "$held"
holder="$(docker run -d --init --network "container:$held" --label "$LABEL" --entrypoint node "$IMAGE" -e "
require('node:http').request({ host: '127.0.0.1', port: 8080, path: '/hold', headers: { Connection: 'Upgrade', Upgrade: 'websocket' } })
  .on('upgrade', (response, socket) => { socket.on('error', () => {}); console.log('open'); })
  .end();
setInterval(() => {}, 1000);")"
wait_log "$holder" open || not_ok "shutdown: WebSocket opened"
docker stop -t 10 "$held" >/dev/null
check "shutdown: with a WebSocket open, stops within 10 s with status 0" test "$(exit_code "$held")" = 0
check "shutdown: the app's SIGTERM handler ran" grep -q 'fixture handled SIGTERM' <<<"$(docker logs "$held" 2>&1)"
docker rm -f "$holder" "$held" >/dev/null

# ------------------------------------------------------- killed Nginx master
crashed="$(stopping_app)"
check "killed master: healthcheck passes before" wait_healthy "$crashed"
docker exec "$crashed" sh -c 'kill -9 "$(ps -o pid,args | awk "/nginx: master/ && !/awk/ { print \$1 }")"'
check "a killed Nginx master stops the container with status 1, orphaned workers included" \
    test "$(exit_code "$crashed")" = 1
docker rm -f "$crashed" >/dev/null

# --------------------------------------------------------- derived nginx.conf
# The nginx.conf of the earlier image, as a derived image may still ship it, with its body limit edited.
sed 's/client_max_body_size 51m;/client_max_body_size 1m;/' "$(dirname "$0")/tests/nginx.published.conf" > "$fixture/nginx.earlier.conf"
printf 'no_such_directive;\n' > "$fixture/nginx.broken.conf"
chmod a+r "$fixture/nginx.earlier.conf" "$fixture/nginx.broken.conf"
earlier="$(stopping_app -v "$fixture/nginx.earlier.conf:/etc/nginx-nodejs/nginx.conf:ro")"
check "derived nginx.conf: healthcheck passes" wait_healthy "$earlier"
expect "derived nginx.conf: proxies with the current proxy.conf" "$earlier" \
    '.body | fromjson | .headers."x-forwarded-host" == "127.0.0.1:8080"' GET /echo
expect "derived nginx.conf: its own client_max_body_size applies" "$earlier" '.status == 413' POST /upload '{"Content-Length":"2097152"}'
docker rm -f "$earlier" >/dev/null
code=0
output="$(timeout 60 docker run --rm --init --network none --label "$LABEL" \
    -v "$fixture/nginx.broken.conf:/etc/nginx-nodejs/nginx.conf:ro" "$IMAGE" 2>&1)" || code=$?
check "a broken nginx.conf exits 78" test "$code" = 78
check "a broken nginx.conf prints Nginx's own error" grep -q 'unknown directive "no_such_directive"' <<<"$output"

# ------------------------------------------------------- config validation
for args in "-e NODE_PORT=8080 $IMAGE" "-e RUNTIME_MODE=staging $IMAGE" "$IMAGE sh -c true" \
    "-e NGINX_WORKER_PROCESSES=0 $IMAGE" "-e NGINX_WORKER_PROCESSES=65 $IMAGE" "-e NGINX_WORKER_PROCESSES=many $IMAGE" \
    "-e NGINX_WORKER_CONNECTIONS=10 $IMAGE" "-e NGINX_WORKER_CONNECTIONS=lots $IMAGE" \
    "-e NODE_MAX_OLD_SPACE_SIZE=huge $IMAGE" "-e NODE_MAX_OLD_SPACE_SIZE=4 $IMAGE" \
    "-e NGINX_CLIENT_MAX_BODY_SIZE=0 $IMAGE" "-e NGINX_CLIENT_MAX_BODY_SIZE=big $IMAGE"; do
    code=0
    # shellcheck disable=SC2086
    timeout 60 docker run --rm --init --network none --label "$LABEL" $args >/dev/null 2>&1 || code=$?
    check "invalid config exits 78: $args" test "$code" = 78
done

finish
