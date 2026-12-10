# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.10.8] — 2026-12-10

This release moves the image to Node 24.24, the fix of Node.js's December
2026 security release. Nothing in the proxy's behaviour or configuration
changes. **Rebuild your images.**

### Security

- **The image runs Node 24.24 (#226).** Node.js's
  [December 2026 security release](https://nodejs.org/en/blog/vulnerability/december-2026-security-releases)
  fixes Node 24 in 24.24.0 alone; the 24.22 minor the image followed gets none
  of its fixes. They include four High issues: a TLS client that stays
  `authorized` after renegotiating to an untrusted certificate
  (CVE-2026-143942), IP SAN matching skipped for a bracketed IPv6 literal
  (CVE-2026-143943), an HTTP/2 use-after-free (CVE-2026-143941) and a PEM key
  that blocks the event loop (CVE-2026-143948), with Medium issues in TLS
  session resumption, SNI and mTLS checks. Both Dockerfile stages now build
  `FROM node:24.24-alpine`, and CI and the release workflow run Node 24.24.
  **Action:** rebuild the image from this release with `--pull`.

## [0.10.7] — 2026-12-02

This release removes `cross-env`, and with it `cross-spawn`, from the runtime
image. Nothing in the proxy's behaviour or configuration changes. **Rebuild
your images.**

### Security

- **The runtime image carries no `cross-spawn` (#222).** `cross-env` was listed
  as a production dependency although no script and no source file uses it, so
  the image carried it and its `cross-spawn` 7.0.6, which Trivy reports as
  [CVE-2026-137199](https://avd.aquasec.com/nvd/cve-2026-137199) (CRITICAL,
  fixed in 7.1.0 and 6.0.7). The proxy never spawns a process through it, so
  the vulnerable code is not reachable; the finding still shows in every scan
  of an image built from 0.10.6 or earlier. `cross-env` is removed, and with
  it `cross-spawn`, `which`, `isexe`, `path-key`, `shebang-command`,
  `shebang-regex` and `@epic-web/invariant`. **Action:** rebuild the image from
  this release.

### Changed

- **Development only (#217).** `@biomejs/biome` moves to 2.6.7, `jose`, which
  the tests sign tokens with, to 6.2.17, `supertest` to 7.3.2, `vite` to 8.3.8
  and `vitest` to 5.1.0. None of them reach the image.

## [0.10.6] — 2026-11-18

This release removes Node's C headers from the runtime image. Nothing in the
proxy's behaviour or configuration changes. **Rebuild your images, without the
cache for the runtime stage.**

### Security

- **The runtime image carries no Node C headers (#218).** `node:24.22-alpine`
  ships `/usr/local/include/node` (6.6 MB), which only a native-addon build
  needs. Amazon Inspector reads the OpenSSL version from
  `include/node/openssl/archs/*/opensslv.h` and reports every OpenSSL advisory
  against the image: on an image built from 0.10.5 (linux/arm64), 8 CVEs that
  OpenSSL itself rates Low, 4 of them HIGH by NVD. The runtime stage now
  deletes the headers, and CI fails when they are in the image. The OpenSSL
  that `node` links in (3.5.9) is unchanged; a fix for it arrives only with a
  Node release. As in 0.10.5, the files stay in the base image's own layer, so
  a scanner that reads every layer still lists them. **Action:** rebuild the
  image from this release with `make docker`, or pass
  `--pull --no-cache-filter=runtime` to your own `docker build`.

### Changed

- **Development only (#213, #216).** A scheduled workflow builds the runtime
  image of `develop` and of the latest release each day, runs the image smoke
  test on it, fails when the image's Node major has a newer security release,
  and scans it with Trivy (HIGH and CRITICAL findings that have a fix).

## [0.10.5] — 2026-11-13

This release removes the package managers the runtime image never uses.
Nothing in the proxy's behaviour or configuration changes. **Rebuild your
images, without the cache for the runtime stage.**

### Security

- **The runtime image carries no package manager but apk (#214).** The npm
  that `node:24.22-alpine` bundles (11.19.1) contains brace-expansion 5.0.9
  (CVE-2026-102276, CVE-2026-102278) and undici 6.28.0 (CVE-2026-109383,
  CVE-2026-109869, CVE-2026-19534, CVE-2026-87018), which Trivy reports as 6
  HIGH in an image built from 0.10.4. The proxy runs `node dist/src/app.mjs`
  and never calls npm, so the runtime stage now deletes npm, npx, corepack and
  yarn, and CI fails when any package manager other than apk is in the image.
  The files stay in the base image's own layer, so a scanner that reads every
  layer still lists them; one that reads the final filesystem, as Trivy does
  by default, no longer does. **Action:** rebuild the image from this release
  with `make docker`, or pass `--pull --no-cache-filter=runtime` to your own
  `docker build`. `docker exec <container> npm …` (or `npx`, `yarn`,
  `corepack`) now fails with "not found"; debug with another image instead.

### Changed

- **Development only (#214).** The `docker-image` CI job builds with
  `--pull --no-cache-filter=runtime`, as `make docker` does.

## [0.10.4] — 2026-11-13

This release makes the runtime image take Alpine's current packages each time
it is built. Nothing in the proxy's behaviour or configuration changes.
**Rebuild your images, without the cache for the runtime stage.**

### Security

- **The runtime image takes Alpine's current packages at each build (#211).**
  The official Node image is rebuilt only some time after Alpine publishes a
  fix, so `--pull` alone does not bring Alpine's fixes in: on 2026-11-13
  `node:24.22-alpine` (Alpine 3.24.4) still held `zlib-1.3.2-r1`, which image
  scanners report as CVE-2026-4738 (critical), while the Alpine 3.24 repository
  already had `zlib-1.4-r0`. In the image only apk links that library; Node
  links its own zlib, which a Node patch changes and `--pull` brings in. The
  runtime stage now runs `apk upgrade --no-cache`, and CI
  fails when an installed Alpine package is older than the repository's. An
  image built from 0.10.3 or earlier carries the base image's packages.
  **Action:** rebuild the image from this release with `make docker`, or pass
  `--pull --no-cache-filter=runtime` to your own `docker build`: a cached
  `apk upgrade` layer keeps the packages of an earlier build.

## [0.10.3] — 2026-11-07

This release moves `qs` to 6.17.0, which fixes a denial of service. Nothing in
the proxy's behaviour or configuration changes. **Rebuild your images.**

### Security

- **`qs` 6.17.0 for GHSA-6pq8-jhm2-2vcw (#207).** `qs` 6.7.0–6.16.0 is
  affected by
  [GHSA-6pq8-jhm2-2vcw](https://github.com/advisories/GHSA-6pq8-jhm2-2vcw)
  (moderate): `qs.stringify` with `arrayFormat: 'comma'` throws an uncaught
  `TypeError` on an array element whose own `toString` is not callable, a
  denial of service. It reaches the proxy through `express`, whose `qs ^6.16.0`
  range already admits the fix, so the lockfile is the whole change. An image
  built from 0.10.2 or earlier carries 6.16.0. **Action:** rebuild the image
  from this release.

### Changed

- **Development only (#206, #208).** `@biomejs/biome` moves to 2.6.4,
  `@types/node` to 26.6.6 and `jose`, which the tests sign tokens with, to
  6.2.14. None of them reach the image.

## [0.10.2] — 2026-10-25

This release moves `body-parser` to 2.4.0, which fixes a denial of service.
Nothing in the proxy's behaviour or configuration changes. **Rebuild your
images.**

### Security

- **`body-parser` 2.4.0 for GHSA-27r3-jxmh-p828 (#204).** `body-parser`
  2.0.0–2.3.x is affected by
  [GHSA-27r3-jxmh-p828](https://github.com/advisories/GHSA-27r3-jxmh-p828)
  (CVE-2026-111181, high): denial of service via trailing bytes after a
  compressed request body. It reaches the proxy through `express`, whose
  range already admits 2.4.0, so the lockfile is the whole change. An image
  built from 0.10.1 or earlier carries 2.3.0. **Action:** rebuild the image
  from this release.

### Changed

- **Development only (#203, #204).** `vite`, which vitest runs on, moves to
  8.3.5 and is now a declared development dependency. That closes
  GHSA-587h-7wmj-h5pm (high), GHSA-698v-4r3x-3vcv, GHSA-r825-w8mm-5pxw,
  GHSA-rq7h-c2jc-7f22 (moderate) and GHSA-9jrq-w75r-8gcw (low), none of which
  reach the image. Dependabot no longer proposes a new Node major for the
  base image; the weekly entry still proposes 24.x minors and patches.

## [0.10.1] — 2026-10-22

This release moves the image and CI to Node 24.22.1, which carries the fixes of
the 2026-10-21 Node.js security release. Nothing in the proxy's behaviour or
configuration changes. **Rebuild your images.**

### Security

- **The image runs Node 24.22.1, the October 2026 Node.js security release
  (#200).** The release fixes CVE-2026-111497 (Brotli decoder out-of-bounds
  write, remote code execution), CVE-2026-105482 (`dns.resolve` truncates
  names containing NUL), CVE-2026-105483 and CVE-2026-106069 (TLS certificate
  hostname bypasses), CVE-2026-105481 (keep-alive socket processes a response
  written before the request), CVE-2026-106072 (DNS SANs authenticate
  non-canonical IPv4 endpoints), CVE-2026-106074 (`crypto.randomUUID()` and
  `randomInt()` entropy cached in startup snapshots) and CVE-2026-106073
  (Permission Model bypass with `fs.realpathSync`), and updates OpenSSL,
  undici, c-ares and the bundled CA certificates. See the
  [Node.js advisory](https://nodejs.org/en/blog/vulnerability/october-2026-security-releases).
  The base image was `node:24-alpine`, so a build host that held an older
  image kept building on a vulnerable Node. **Action:** rebuild the image
  with `--pull` (`make docker` now does).

### Changed

- **The base image is pinned to the Node minor, `node:24.22-alpine`, instead
  of `node:24-alpine` (#200).** Until Node publishes the next 24.x minor, a
  rebuild with `--pull` takes this minor's newest patch. After that the tag
  no longer changes: a newer Node arrives only with a release of the proxy
  that moves the `FROM` lines (Dependabot now proposes them weekly), and
  rebuilding this release keeps Node 24.22. **Action:** build with `--pull`.
  A host that pulled `node:24.22-alpine` between 2026-10-14 and 2026-10-21
  holds the vulnerable 24.22.0 under that tag, and a build without `--pull`
  keeps it.
- **`make docker` and `make docker/builder` build with `--pull` (#200).**

## [0.10.0] — 2026-10-21

This release hardens what the proxy forwards and how it boots, and most of it
is breaking: read every **BREAKING** entry under Changed before upgrading. In
short, the image listens on 8080 as uid 1000; configuration values that used
to misbehave quietly now stop the boot; the upstream no longer receives the
session cookie, a caller's `Forwarded` or a caller-chosen `X-Real-IP`, and
validation mode refuses any `Authorization` that is not exactly one RFC 6750
Bearer credential; and with `CORS_ORIGIN_PATTERN` set, CORS answers only
preflights under `HTTP_PATH_PREFIX` and the CORS grant is the proxy's alone.

### Changed

Eleven of the changes below are breaking, marked **BREAKING**. Each says what
an operator sees and what to do.

- **BREAKING: CORS answers only preflights, and only under
  `HTTP_PATH_PREFIX` (#148, #181).** Applies while `CORS_ORIGIN_PATTERN` is
  set. `cors` was mounted at the root and answered every `OPTIONS` `204`,
  outside the prefix and without `Origin` (`OPTIONS /_healthcheck` excepted,
  which Express answers `200`, as before). Now a preflight — `OPTIONS` with
  `Origin` and `Access-Control-Request-Method` — under the prefix is answered
  `204`, neither forwarded nor logged; an `OPTIONS` outside the prefix is
  `404`, as any other method there is; any other `OPTIONS` under the prefix is
  an ordinary request, without CORS fields: the mode handles it as it handles
  any other request, and forwards it upstream and logs it. **Action:** a
  health check that probes with `OPTIONS` — HAProxy's `option httpchk` sends
  `OPTIONS /` by default — no longer gets the proxy's `204`, but the
  upstream's answer (under the prefix) or `404` (outside it); probe
  `GET /_healthcheck`. An upstream now receives the non-preflight `OPTIONS`
  requests under the prefix.
- **BREAKING: the CORS grant on a proxied answer is the proxy's alone
  (#170, #181).** Applies while `CORS_ORIGIN_PATTERN` is set. An upstream's
  `Access-Control-Allow-Origin` and `Access-Control-Allow-Credentials` no
  longer reach the caller, whether or not the proxy granted the origin; its
  other `Access-Control-*` fields, such as `Access-Control-Expose-Headers`,
  still do. Until now the upstream's value replaced the proxy's.
  **Action:** `CORS_ORIGIN_PATTERN` is now the only gate on credentialed
  cross-origin reads. Anchor it (`^…$`); an unanchored
  `https://app\.example\.com` also admits `https://app.example.com.evil.net`,
  and a pattern matching `null` admits sandboxed frames, `file:` pages and
  some redirected requests. Add to it any origin that relied on the
  upstream's own grant. Boot now warns about such patterns (see Added).
- **BREAKING: configuration values that misbehaved quietly now stop the boot,
  naming the key (#184).** Most were accepted before and then went wrong
  without a word; a few that worked are refused so that each key has one
  form:
  - `UPSTREAM_BASEURL` (`upstream.baseURL`) must be an http(s) origin,
    `scheme://host[:port]` with at most one trailing `/`. A path was dropped
    (`http://h/v1` never sent `/v1`) and `""` crashed with a raw
    `AssertionError`. A value without a scheme (`upstream:8080`), which the
    proxy sent as `http://upstream:8080`, is refused too, as are a query, a
    fragment, userinfo and port `0`. The value is held as its origin.
  - `HTTP_PORT` must be an integer from 1 to 65535; `""` listened on a random
    port, and `0` is refused too.
  - `HTTP_PATH_PREFIX` must be `/` or `/`-separated segments of letters,
    digits and `- . _ ~`, starting with `/` (one trailing `/` is allowed).
    `api` made every request `404`, `/:x` mounted under every first segment;
    route syntax, empty segments, `.`/`..` segments and other characters are
    refused, and so is `""`, which mounted at the root as `/` does.
  - `HTTP_HOSTNAME` may not be empty or contain whitespace; `""` listened on
    every interface.
  - `CORS_ORIGIN_PATTERN` that does not compile is refused naming the key; it
    used to crash with a raw `SyntaxError`.
  - `INTROSPECT_CACHE_TTL_SEC` must be an integer of at least 0 (`0` turns the
    cache off, as documented); `""` and negative values silently turned it
    off, and a fraction was accepted.
  - `INTROSPECT_TIMEOUT_MS` and `INJECTION_TIMEOUT_MS` may not exceed
    2147483647: above that a Node timer fires after 1 ms, so every provider
    call aborted.
  - `INJECTION_TOKEN_CACHE_SAFETY_MARGIN_SEC` may not be `""`, which was read
    as `0`.
  - `INJECTION_PROVIDER_ORIGIN` and `INJECTION_PUBLIC_ORIGIN` may not name
    port `0`.

  Every integer key — these and `INTROSPECT_CACHE_MAX_ENTRIES`,
  `INJECTION_TOKEN_CACHE_TTL_SEC` and `INJECTION_TOKEN_CACHE_MAX_ENTRIES`,
  whose ranges are unchanged — is read from decimal digits, with whitespace
  around them allowed; `1e3`, `0x50` and `+80`, which were read as numbers,
  are refused.
  **Action:** start the new version against each deployment's configuration
  before rolling it out, and fix every key it names: drop the path from
  `UPSTREAM_BASEURL` (it was never applied) and write its scheme
  (`http://upstream:8080`), give `HTTP_PATH_PREFIX` its leading `/` (`/` for
  an empty value), and write integers as plain decimal digits.
- **BREAKING: injection mode no longer forwards the session cookie upstream
  (#183).** Every pair named `INJECTION_SESSION_COOKIE_NAME`
  (`auth.injection.sessionCookieName`) is removed from `Cookie` on every
  request the mode forwards — with a minted token, without one, and on the
  exchange path. The other cookies still arrive, in order; when the session
  cookie was the only one, `Cookie` is absent. A `Cookie` without the session
  cookie is forwarded byte for byte. There is no setting to keep forwarding
  it. **Action:** an upstream that read the session cookie — for example a
  synchronizer-token CSRF check keyed on the session — must switch to its own
  CSRF cookie (double-submit), an `Origin` / `Sec-Fetch-Site` check, or a
  claim in the injected token; the README's CSRF section says so.
- **BREAKING: validation mode refuses a `Bearer` credential that is not
  exactly RFC 6750 (#185).** `Authorization` must be `Bearer`, one space and
  a `b64token` (`A-Za-z0-9-._~+/`, then `=` padding), and nothing else.
  Anything after the token (`Bearer t extra`), or any other character, is
  answered `400 Invalid Token Type` with
  `WWW-Authenticate: Bearer error="invalid_request"` (and `realm` when
  configured). Until now the first word after `Bearer` was introspected and
  the whole header was forwarded. No `Authorization`, or an empty one, is
  still forwarded; another scheme (`Basic …`, a lowercase `bearer`) is still
  `400` with the realm-only challenge, or none without a realm. **Action:**
  make clients send exactly `Bearer <token>`; a client that appended data
  after the token is now refused.
- **BREAKING: validation mode refuses a request with more than one
  `Authorization` line (#185).** `400 Invalid Token Type`, with
  `error="invalid_request"` when any line names `Bearer`. Until now Node kept
  the first line and the proxy read only that. **Action:** make sure no
  client or hop in front adds a second `Authorization` line.
- **BREAKING: the upstream is told where a request came from, as this proxy
  saw it (#195).** Until now the caller's `X-Forwarded-For`,
  `X-Forwarded-Host`, `Forwarded` and `X-Real-IP` reached the upstream as
  sent, and the proxy added none.
  - `X-Forwarded-For`: the inbound entries, then the proxy's peer address
    (`unknown` if the socket no longer has one). On `HTTP_HOSTNAME=::` an IPv4
    peer is written IPv4-mapped (`::ffff:10.0.0.5`).
  - `X-Real-IP`: the proxy's peer address; absent if the socket no longer
    has one.
  - `X-Forwarded-Host`: the `Host` the proxy received, replacing any inbound
    value; absent when the request had no `Host`.
  - `Forwarded`: removed.
  - `X-Forwarded-Proto`: passed on as received.

  A caller can no longer choose the address the upstream reads from these
  fields; it still chooses `Host`, unless a hop in front admits only the
  public hosts. **Action:**
  - count this proxy as one more trusted hop in the upstream's
    `X-Forwarded-For` handling (Express `trust proxy` goes from 1 to 2 behind
    one load balancer), or list its address where trust is by range;
  - read the client address from `X-Forwarded-For`, not `X-Real-IP`, which
    behind a load balancer is now the balancer;
  - an upstream that read `Forwarded` falls back to `X-Forwarded-*`;
  - if a hop in front rewrites `Host`, make it pass the public host as `Host`;
    an `X-Forwarded-Host` it sets is replaced;
  - have the TLS terminator in front set `X-Forwarded-Proto`, and keep clients
    from reaching the proxy directly where the upstream relies on it;
  - an upstream that builds absolute URLs checks the host against its own
    list;
  - read no other forwarding-style field (`X-Client-IP`, `True-Client-IP`,
    `X-Forwarded-Port`, …): they arrive as the caller sent them.
- **BREAKING: upstream requests no longer go through a forward proxy from
  the environment (#182).** Node applies `NODE_USE_ENV_PROXY` with
  `HTTP_PROXY` / `HTTPS_PROXY` through its global agent, which the upstream
  request no longer uses (see "One upstream connection per request" below).
  Provider calls are unaffected. **Action:** a deployment that set
  `NODE_USE_ENV_PROXY=1` to reach the upstream through a forward proxy must
  make the upstream reachable directly; the proxy has no forward-proxy
  setting.
- **BREAKING: the image listens on 8080, not 80 (#187).** The image sets
  `HTTP_PORT=8080` and `EXPOSE 8080`, a port a non-root process can bind;
  the configuration's own default, 80, still applies outside the image.
  **Action:** publish `-p <host>:8080`, or point the Service or load balancer
  target port at 8080. Setting `HTTP_PORT=80` instead also needs
  `net.ipv4.ip_unprivileged_port_start=0` or `CAP_NET_BIND_SERVICE`, since the
  process is no longer root. A `port` written in a replacement
  `application.conf` that keeps the shipped `port = ${?HTTP_PORT}` line is
  overridden by the image's `HTTP_PORT`, and so is the port the
  `HEALTHCHECK` probes: set `HTTP_PORT` instead.
- **BREAKING: the image runs as `node` (uid 1000), not root (#187).** Its
  files, and `/home/node` that holds them, belong to root and are only read,
  so the process cannot replace its own code or configuration, and the
  container can run with a read-only root filesystem (`--read-only`,
  `readOnlyRootFilesystem: true`) when the operator turns it on.
  **Action:** a file mounted into the container — a replacement
  `application.conf` at `/home/node/dist/config/application.conf`, for
  instance — must be readable by uid 1000.
- **BREAKING: building the image needs Docker Engine 25 or later (#187).**
  The `HEALTHCHECK` uses `--start-interval`. **Action:** build with Docker
  Engine 25 or later.
- **A proxied answer carries the proxy's `x-request-id` (#170, #181).** It
  is the id the proxy logs under and sends upstream; an upstream's own id no
  longer replaces it.
- **The caller's `Accept-Charset` reaches the upstream unchanged (#166,
  #180).** The upstream received `Accept-Charset: utf-8` on every request in
  place of the caller's; now it receives the caller's, or none.
- **No `X-Powered-By: Express` (#181).** The proxy's own answers carry no
  `X-Powered-By`; a proxied answer carries the upstream's, if it sends one.
- **No upstream connection is reused (#182).** Each proxied request opens its
  own connection to the upstream and closes it after the answer, so each
  costs a TCP connect, plus a full TLS handshake toward an `https` upstream.
  Expect more connection churn and connect latency toward the upstream.
- **The image runs `node` directly as PID 1 (#187).** SIGTERM reaches the
  graceful shutdown with no package manager in between, and stdout carries
  only the proxy's NDJSON lines: no pnpm banner, no `ELIFECYCLE` line.
- **`pnpm run build` compiles `tsconfig.build.json` (#187).** `dist/` no
  longer contains the tests (`**/__tests__`), type declarations or
  declaration maps.
- **Dependencies (#179).** `@o3co/ts.hocon` `^1.14.3` (from 1.13.0), `zod`
  `^4.6.7` (from 4.6.6).

### Added

- **`Via` on every upstream request (#166, #180).** RFC 9110 §7.6.3: the
  proxy appends `<received HTTP version> auth.proxy` after the inbound
  members (`Via: 1.1 auth.proxy`, or `Via: 1.1 lb, 1.1 auth.proxy`). It
  names no host or port and has no setting; answers to the caller get no
  `Via` of the proxy's. **Action:** nginx with `gzip_proxied off` (its
  default) neither compresses answers to requests carrying `Via` nor serves
  `gzip_static` files; set `gzip_proxied any;` on an nginx upstream.
  Upstreams behind a front that already sent `Via` (CloudFront does) see
  no difference.
- **Boot warnings about a broad `CORS_ORIGIN_PATTERN` (#184).** The proxy
  still boots and uses the pattern, and logs, at `warn`, once each:
  `cors.origin_pattern_unanchored` (a top-level alternative is not `^…$`),
  `cors.origin_pattern_admits_null`,
  `cors.origin_pattern_admits_foreign_origin` (it admits
  `https://attacker.invalid` or `http://attacker.invalid`),
  `cors.origin_pattern_unescaped_dot` (`app.example` also admits
  `appxexample`) and `cors.origin_pattern_unbounded_wildcard`
  (`.*example\.com` also admits `evilexample.com`). The check is syntactic:
  it can miss a broad pattern and flag a narrow one.
- **A `HEALTHCHECK` in the image (#187).** busybox `wget` asks
  `GET /_healthcheck` on `127.0.0.1:${HTTP_PORT}`, so `docker ps` shows
  `healthy`. It is a liveness probe; Kubernetes ignores it. If
  `HTTP_HOSTNAME` names an address `127.0.0.1` does not reach — `localhost`
  among them, which resolves to `::1` in the image — override the
  healthcheck.
- **An Operations section in the README (#196).** What a deployment needs
  beyond the settings: always set `UPSTREAM_BASEURL`, `INTROSPECT_URL` and
  `INJECTION_PROVIDER_ORIGIN` (their defaults name `localhost:3000`); mount a
  replacement configuration at `/home/node/dist/config/application.conf`;
  keep the orchestrator's grace period above the 10-second drain (compose's
  and `docker stop`'s 10-second default leaves no margin); size memory for
  buffered request bodies; keep-alive behind nginx and ALB-style balancers;
  what a preflight answer grants; and that **`DEBUG=express-http-proxy` (or
  `DEBUG=*`) prints every proxied request's `Authorization` and cookies to
  stderr** — never set it where real credentials pass. "Provider rate
  limiting" adds that one anonymous client sending random tokens (validation
  mode) or random session cookies (injection mode, when the provider does not
  list the proxy) can spend the per-instance budget; rate-limit requests
  carrying `Authorization` or the session cookie at the ingress.

### Removed

- **From the image (#187):** pnpm (the base image's own npm and corepack
  remain, never run), the compiled tests, `/home/node/config` (never read:
  the entry point reads `/home/node/dist/config/application.conf`) and the
  `src -> dist` symlink. **Action:** a container command that runs `pnpm`
  or a path under `/home/node/src` must run `node dist/src/app.mjs`, the
  image's own command.

### Fixed

- **`Vary` lists both sides (#170, #181).** An upstream's `Vary` replaced the
  proxy's `Vary: Origin`, so a shared cache could serve one origin's CORS
  answer to another. The proxy's members come first, then the upstream's
  not already listed (case-insensitive); `*` from either side gives `*`.
- **One upstream connection per request (#182).** On Node 19 and later the
  global agent kept upstream connections alive, so when the upstream did not
  answer `Connection: close`, several callers' requests went on one upstream
  connection (RFC 9112 §9.6), and a caller could get a spurious `400` on a
  connection the upstream had already closed. Each request now has a
  connection of its own.
- **An early upstream answer ends the upload (#182).** An upstream that
  answers before reading the whole body (a `413` on the headers) is sent no
  more of it, and its connection is closed once the caller has the answer.
- **The README's shutdown period (#196).** The drain is a fixed 10 seconds,
  exiting `0` when clean and `1` past the deadline; the README implied a
  `drainTimeoutMs` setting that does not exist.

### Security

- **An origin the pattern refuses is granted nothing (#148, #181).** It, and
  a request without `Origin`, received `Access-Control-Allow-Credentials:
  true`, and on a preflight the allowed methods and its requested headers
  echoed back. Now only `Vary: Origin` (and a preflight's `204`).
- **An upstream can no longer widen `CORS_ORIGIN_PATTERN` (#170, #181).**
  An upstream reflecting any `Origin` with credentials granted origins the
  pattern refused. Also BREAKING under Changed.
- **A form body reaches the upstream as the bytes that arrived (#182).** An
  `application/x-www-form-urlencoded` body that parsed as JSON was
  re-serialised without encoding: `{"a":"1&role=admin","b":"x y"}` reached
  the upstream as `a=1&role=admin&b=x y`, and a bare JSON number or `true` as
  nothing. That broke signed bodies and let a WAF in front of the upstream
  read a different body from the upstream.
- **The upstream receives only the `Authorization` that was introspected
  (#185).** `Bearer good <second token>` was introspected as `good` and
  forwarded whole, so an upstream reading the header differently read a
  token the provider never checked. Also BREAKING under Changed.
- **The session cookie stays at the proxy (#183).** It is the longer-lived
  credential tokens are minted from; it no longer reaches the upstream, its
  logs or its instrumentation. Also BREAKING under Changed.
- **A caller can no longer choose the client address an upstream reads
  (#195).** Its `X-Forwarded-For` gets the proxy's entry last, and its
  `X-Real-IP`, `X-Forwarded-Host` and `Forwarded` are replaced or removed.
  Also BREAKING under Changed.
- **An inbound `x-request-id` is bounded (#186).** It goes on every log line
  about the request and on every call the proxy makes for it, so one longer
  than 200 characters, or with any character outside
  `A-Z a-z 0-9 - . _ ~ + / =` (whitespace, controls, quotes, `\`, `,`, `;`,
  other punctuation, non-ASCII), is replaced by a fresh id, as a missing one
  is; so are two `x-request-id` lines, which Node joins with `, `. The
  request is not refused, the replaced value is not logged, and the answer's
  `x-request-id` carries the id in use. UUIDs, ULIDs, base64 / base64url, W3C
  trace ids and the proxy's own ids are reused as before.

## [0.9.0] — 2026-10-20

Injection mode works with auth.provider v0.18.0-rc.1 or later. That provider
refuses a session grant unless the browser request it is made for passes its
same-origin check, and takes the request's address and scheme from
`X-Forwarded-For` and `X-Forwarded-Proto` sent by a proxy it trusts. In 0.8.0
the session grant carried only the session cookie and `X-Request-Id`, so
behind this proxy such a provider refused every grant: `401` for the missing
same-origin evidence (here `401 session_required`), or, when it trusted the
proxy, `503` for the missing `X-Forwarded-For` (here
`502 provider_unavailable`). The README's "Calling auth.provider's session grant"
lists what to configure on both sides. In short: set
`INJECTION_PUBLIC_ORIGIN`, list the load balancer in front of this proxy in
`INJECTION_TRUSTED_PROXIES`, and list only the injection-mode proxies in the
provider's `http.trusted-proxies`.

### Added

- **Provider calls say where the request came from (#176, #178).** The
  session grant and the external credential exchange set `X-Forwarded-For`
  (when the address is known) and `X-Forwarded-Proto` whole, never appending
  to what the client sent: the socket's peer and scheme, or, from a peer
  listed in the new `INJECTION_TRUSTED_PROXIES`
  (`auth.injection.trustedProxies`), the address found by walking
  `X-Forwarded-For` from the right to the first hop outside the list, and a
  single `http`/`https` `X-Forwarded-Proto`. The list is whitespace-separated
  IP addresses and `address/prefix` ranges, empty by default; a port, an IPv6
  zone ID or a host name fails at boot. A single entry that trusts every IPv4
  or every IPv6 address (`0.0.0.0/0`, `::/0`, `::ffff:0:0/96`, `::/80`, …)
  boots with the warning `injection.trusted_proxies_trust_all`: with it, any
  browser on the session grant and any client of the exchange can choose the
  address the provider counts its rate limit against. Several entries that
  only together cover everything are not detected. A provider that lists this
  proxy in `http.trusted-proxies` now counts its per-source limits by the
  browser's or the exchange client's source instead of by the proxy.
  **Action:** list the load balancer or ingress that terminates TLS in front
  of this proxy in `INJECTION_TRUSTED_PROXIES` (behind CloudFront and an ALB,
  both the ALB's subnet and CloudFront's origin-facing ranges); otherwise the
  proxy sees `http`, the session cache answers nothing (see Changed), and a
  provider with secure cookies refuses the grant. On the provider, list only
  the injection-mode proxies' addresses in `http.trusted-proxies`: a
  validation-mode proxy, or a client, inside a listed range reaches the
  provider with no `X-Forwarded-For`, which the provider answers `503` on
  per-source rate-limited routes (here `502`). The proxy sends exactly one
  address in `X-Forwarded-For`, which the provider's default
  `http.proxy-hops` of 1 covers.
- **The session grant forwards the browser's own `Origin`, `Sec-Fetch-Site`
  and `Referer` (#176).** Exactly as received, and none of them when the
  browser sent none. The exchange sends none of them.
- **`INJECTION_PUBLIC_ORIGIN` (`auth.injection.publicOrigin`) (#176, #178).**
  The origin browsers reach this proxy at, the same as the provider's
  `http.public-origin`: `scheme://host[:port]` with scheme `http` or `https`,
  optionally one trailing `/`, stored with scheme and host lower-cased and
  the default port dropped. Any other form — a path, query, fragment or
  userinfo, even one that normalises away — fails at boot naming the key. It
  decides which requests the session token cache may answer (see Changed).
  Optional, but unset it effectively turns the session cache off, and boot
  warns once with `injection.public_origin_unset`.

### Changed

One change below is breaking, marked **BREAKING**.

- **BREAKING: only a request that shows it is same-origin is answered from
  the session token cache (#176, #178).** A cache hit, or a grant another
  request is already making, never reaches the provider, so it would skip the
  provider's same-origin check. The cache and the in-flight grants now answer
  only a request that passes the provider's check as far as the proxy can
  see it: the scheme the proxy vouches for equals `INJECTION_PUBLIC_ORIGIN`'s
  (`https` while it is unset); `Origin` and the origin of `Referer`, when
  present, equal `INJECTION_PUBLIC_ORIGIN` (`Origin: null` keeps the request
  out); `Sec-Fetch-Site`, when present, is `same-origin`; and the request
  either has that `Origin` or sends `Sec-Fetch-Site: same-origin`. Any other
  request with the session cookie — a foreign or missing `Origin`, a foreign
  `Referer`, a top-level navigation (`Sec-Fetch-Site: none`, including typed
  URLs and bookmarks), a client that sends neither header — calls the
  provider itself with its own headers, gets the provider's answer, and its
  grant is neither cached nor shared with concurrent requests.
  `injection.grant_fetch` carries `sameOrigin` (`false` for such a request).
  While `INJECTION_PUBLIC_ORIGIN` is unset, any request with an `Origin` or
  with a `Referer` naming an origin — which browsers send by default — misses
  the cache, so nearly every browser request spends from the provider's
  per-source budget, and a provider `429` reaches the caller as
  `502 provider_unavailable`, with the provider's `Retry-After`.
  **Action:** set `INJECTION_PUBLIC_ORIGIN`, and list the TLS-terminating load
  balancer in `INJECTION_TRUSTED_PROXIES`. Expect top-level navigations and
  non-browser cookie clients to call the provider on every request; a
  provider that checks origin answers them `401 session_required`.
- **The token clients receive the request's source (#176, #178).** A custom
  session grant client passed to the injection router through `deps` now
  receives `caller` (`CallerContext`), and a custom exchange client receives
  `source`; each must send the corresponding headers to work with a provider
  that checks origin or trusts this proxy.
- **Dependencies.** `express` `^5.3.0`, `pino` `^10.4.0`, `zod` `^4.6.6`.

## [0.8.0] — 2026-10-01

### Added

- **`private_key_jwt` client authentication at the provider (#152, #153).**
  Every provider call that authenticates a client — introspection in
  validation mode, the external credential exchange and the session grant in
  injection mode — can carry an RFC 7523 §2.2 assertion instead of a shared
  secret. New, optional environment variables: `CLIENT_KEY` (introspection,
  instead of `CLIENT_SECRET`), `INJECTION_EXCHANGE_CLIENT_KEY` (the exchange,
  instead of `INJECTION_EXCHANGE_CLIENT_SECRET`), `INJECTION_CLIENT_KEY` (the
  session grant, which stays a public client while it is unset), and the
  provider's issuer identifier, `VALIDATION_PROVIDER_ISSUER` (required with
  `CLIENT_KEY`) and `INJECTION_PROVIDER_ISSUER` (required with
  `INJECTION_CLIENT_KEY`, or with `INJECTION_EXCHANGE_CLIENT_KEY` when the
  exchange is enabled). A key is a private JWK as JSON text — Ed25519 (`EdDSA`), EC
  P-256/P-384/P-521 (`ES*`) or RSA of 2048 bits or more (`RS256`, or the JWK's
  `RS*`/`PS*`) — supplied from the environment, not written into
  `application.conf`, which the image build copies. With a key, the call
  carries `client_id`, `client_assertion_type` and `client_assertion` in its
  body and no `Authorization` header; the assertion has `iss` = `sub` = the
  client id, `aud` = the configured issuer, a random `jti`, a 60-second life
  and `typ: client-authentication+jwt`. Boot refuses, naming the configuration
  keys (`auth.validation.client.clientKey`, `auth.injection.providerIssuer`,
  …), a key and a secret for the same client, a key the proxy cannot sign with (its
  `use` or `key_ops` forbid signing, its public members are not its private
  key's, or its `alg` is `Ed25519` rather than `EdDSA` — the key is never
  printed), a key without an issuer, an issuer no key uses, and an issuer the
  provider could not have (not https, except on loopback; a query, fragment,
  userinfo or whitespace). A key the provider refuses — unregistered, rotated
  away, or a clock far enough off — is answered as any refused client
  authentication: `502 Provider Configuration Error` in validation,
  `502 provider_config_error` in injection. A deployment that sets none of
  the new variables sends the same request as before — the same headers with
  the same values, and the same body; only the `Authorization` header's
  position among the headers moved. **Action:** register
  the public key at the provider, then set the key and the issuer (copied
  from the provider's discovery document); the README's "Client
  authentication with a private key" covers switching an existing client and
  rotation.

### Changed

Five of the changes below are breaking, marked **BREAKING**. Each says what an
operator sees on the wire and in the logs, and what to do.

- **BREAKING: an oversized request body is refused before the mode, in the
  mode's refusal shape, and logged (#147, #155).** A body over
  `http.bodyLimitSize` was refused only in the upstream stage, after the mode
  had introspected the token or minted one, with express's HTML `413` page and
  no log line. A declared `Content-Length` over the limit is now refused `413`
  before the mode runs, so it spends none of the provider's budget; a chunked
  body over the limit is refused the same way when the body reader crosses
  the limit, after the mode has run, and the rest is drained so a keep-alive
  connection reaches its next request. Validation
  answers `{ "code", "message" }` and logs `validation.body_too_large`;
  injection answers `{ "error": "body_too_large", "error_description" }` and
  logs `injection.body_too_large`, both at info. `HTTP_BODY_LIMIT_SIZE` is now
  one grammar — a number, optionally `+`, with an optional
  `b`/`kb`/`mb`/`gb`/`tb`/`pb` (1kb = 1024) — and values the body reader used
  to misread fail at boot: `10 megabytes`, `10k`, `" 10mb"` and `10kib` (read
  as 10 bytes), `1e3` (1 byte), `""` (read as the library's default, 1mb), `abc` and `.5mb` (no limit),
  and negative values. Every value read as meant — `10mb`, `1.5MB`, `1024`, `+10mb`, `0` —
  reads the same. **Action:** a deployment whose `HTTP_BODY_LIMIT_SIZE` is
  one of the refused spellings fails to start; write the size it meant. An
  empty `HTTP_BODY_LIMIT_SIZE` ran with a 1mb limit: set `1mb` to keep it,
  since unsetting the variable gives the `10mb` default.

- **BREAKING: an upstream that failed is `502` (`504` on a timeout), logged as
  `<mode>.upstream_unavailable` (#157, #162).** An upstream the proxy could
  not reach was express's HTML `500` page, with the stack on stderr and no
  log event; one that reset
  the connection was answered by the proxying library itself, a bodyless
  `504 text/plain` with `X-Timeout-Reason`, unlogged. A refused connection, an
  unknown host, a host or network that is down, a failed TLS handshake or
  certificate, a reset or hang-up, or an answer that is not HTTP is now `502`,
  and a timeout `504`, in the mode's refusal shape: validation
  `{ "code", "message" }`, injection
  `{ "error": "upstream_unavailable", "error_description" }`, logged at error
  under the new event. A caller that hangs up before a slow upstream answers
  is still not logged. **Action:** alerts on the proxy's `500`s or its
  stderr stacks no longer see an upstream failure — alert on
  `<mode>.upstream_unavailable` (`502`/`504`). Only a
  request the upstream never received is safe to retry blindly.

- **BREAKING: the upstream no longer receives the caller's hop-by-hop fields
  or `Proxy-Authorization` (#160, #164).** Dropped: every field the inbound
  `Connection` names (RFC 9110 §7.6.1), `Keep-Alive`, `TE`, `Upgrade`,
  `Proxy-Connection`, and `Proxy-Authorization`, a credential for this hop
  the proxy does not use (§11.7.2). Kept even when `Connection` names them:
  `Authorization`, `x-request-id` and the proxy's own `connection: close`.
  See Security. **Action:** an upstream that read one of these — a
  `Proxy-Authorization` meant for this proxy, most likely — stops seeing it.

- **BREAKING: introspection reads only a `200` as an answer (#151, #154).**
  A provider answering `201`/`202`/`203`/`206`/… with `{"active":true}` had the
  request forwarded; it is now `502 Bad Gateway`, logged at error under
  `validation.provider_error` with `introspect returned <status>`, its body
  released unread. A `204`/`205` was already `502`, but its line said `introspect
  returned 200 with a body that is not a JSON object…`; it now names the
  status. auth.provider answers `200`, as RFC 7662's examples do, so no
  conforming deployment changes. **Action:** none, unless the provider
  answers introspection with another `2xx`.

- **BREAKING: a request body in a transfer coding other than `chunked` is
  `501` from the proxy (#156, #159).** It was forwarded and answered `400` by
  the upstream. It is refused after the mode has checked or minted the token,
  in the mode's refusal shape, logged `<mode>.request_failed` at error.
  **Action:** a client that sends `Transfer-Encoding: gzip, chunked` sends the
  body uncoded, or in `Content-Encoding`.

- **Whatever else no stage answered is answered in the mode's shape and
  logged (#147, #155).** A body that ended early, or a throw, was express's
  HTML page and a stack on stderr. It is now refused with its own `4xx`/`5xx`
  status (or `500`) as validation `{ "code", "message" }` or injection
  `{ "error": "request_failed", "error_description" }`, logged
  `<mode>.request_failed` — at info for a `4xx`, at error otherwise.

- **`Expect: 100-continue` is answered by the proxy (#158, #161).** It says
  `100 Continue` unless the declared length is over the limit (a chunked
  body, which declares none, is measured as it is read); an
  oversized upload is refused `413` on its headers, before a client that
  waits sends its body, and the connection is then closed rather than kept
  alive. A client that sends the body without waiting may meet the closed
  connection before it reads the `413`; curl, Go, .NET and Java clients wait.
  The expectation is no longer forwarded upstream. See Fixed.

- **A request no router answers is `404 Not Found` at once (#161).** Outside
  `http.pathPrefix` and not the healthcheck, it was express's HTML page
  (`Cannot POST /path`) after reading the whole body, an upload that expected
  100-continue having been invited to send it in full. It is now
  `404` with the text `Not Found`, without reading the body.

- **Graceful shutdown closes a busy kept-alive connection after its last
  answer (#168).** The drain relied on every proxied answer carrying the
  upstream's `Connection: close`, which no longer reaches the caller (see
  Fixed). During a drain, a connection now closes once the request it is
  busy with has been answered in full and its body has arrived, unless a
  later request has arrived on it; a connection that has sent nothing closes
  at once. The close is not announced with `Connection: close`, which could
  drop the answer to a request pipelined behind it: a caller reusing its
  connection may meet one reset, for a request the proxy never read, which
  it can retry. A stalled request head or an early-answered body still holds
  the drain until its deadline.

- `supertest` 7.3.0 and `vitest` 5.0.2 (dev).

### Security

- **`Proxy-Authorization` no longer reaches the upstream (#160, #164).** The
  upstream stage copied every inbound header but `connection` and `host`, so
  a credential the caller presented for this hop went to the upstream. The
  fields the inbound `Connection` names are now dropped too, except
  `Authorization`, `x-request-id` and `Connection`: a caller cannot use
  `Connection` to take away the token the proxy forwards or injected, the
  request id, or the proxy's `connection: close` (which would have the
  upstream socket pooled and reused for the next caller's request). Also
  BREAKING under Changed.

- **An oversized declared body spends none of the provider's budget (#155).**
  It is refused before introspection or a token mint; see Changed.

### Fixed

- **Chunked request bodies reach the upstream (#156, #159).** One that
  arrived chunked was forwarded with both `Transfer-Encoding: chunked` and
  the `Content-Length` set after buffering it, which RFC 9112 §6.2 forbids,
  so a strict upstream answered `400`. The body is now framed by
  `Content-Length` alone, and `Trailer` is dropped with the chunked framing —
  a request carrying `Trailer` was `500`, declared length or not.

- **An `Expect: 100-continue` request within the limit reaches the upstream
  (#158, #161).** Every one with a body was `500`: the expectation was copied
  upstream, Node sent the outbound headers at once, and setting
  `Content-Length` afterwards threw. curl adds the header to large uploads.
  An oversized one was invited, sent in full, and only then refused.

- **A caller's keep-alive connection survives a proxied answer (#165, #167).**
  The upstream's `Connection: close` — its answer to the proxy's own — was
  copied to the caller, closing the caller's connection after every proxied
  answer and dropping pipelined requests. The upstream response's
  `Connection`, the fields it names, `Keep-Alive`, `Proxy-Connection`, `TE`,
  `Upgrade`, `Trailer` and `Proxy-Authenticate` are kept off the caller's
  response; Node announces the connection it keeps or closes. A field the
  proxy set before forwarding (`x-request-id`, the CORS fields) keeps the
  proxy's value when the upstream names it in `Connection`; an upstream that
  sends the field itself still replaces the proxy's value, as in 0.7.0
  (#170). An upstream naming `Transfer-Encoding`, `Connection` or
  `Date` cannot take Node's framing, announcement or `Date` away. A caller
  that read one of these from the upstream stops seeing it. Answers still
  stream. Callers' connections now stay open between proxied answers and
  close after Node's default 5-second keep-alive idle timeout, which the
  proxy does not configure: a load balancer that pools connections to the
  proxy should idle them out in less than that.

- **An upstream answer cut off after it started closes the caller's
  connection and is logged (#163, #169).** It left the caller's connection
  open with nothing logged. It is now logged under
  `<mode>.upstream_unavailable` with an error saying the answer was cut off
  after it started, and the caller's connection is closed, so the caller sees
  the answer end early. An upstream that sent only its head before dropping is
  `502` with the proxy's own head — the upstream's fields (coding, cookies,
  caching, its request id) dropped. An answer of no declared length ended by
  a close cannot be told from one cut short.

## [0.7.0] — 2026-09-24

### Changed

Ten of the changes below are breaking, marked **BREAKING**. Each says what an
operator sees on the wire and in the logs, and what to do.

- **BREAKING: with client credentials configured, a provider `401` to
  introspection is `502 Provider Configuration Error`, not `401 Invalid Token`
  (#95 F7, #111).** RFC 7662 §2.3 has the introspection request authenticated,
  so the provider's `401` refuses whichever credential the request carried.
  With both `CLIENT_ID` and `CLIENT_SECRET` set, that credential is the proxy's
  own Basic header: the caller's token was never examined, and the old answer
  told the caller their token was bad when the deployment was misconfigured.
  The answer is now `502 {"code":502,"message":"Provider Configuration Error"}`
  with no `WWW-Authenticate`, logged at error as
  `introspect refused the proxy's client credentials` under the event
  `validation.provider_config_error`, where 0.6.0 logged `introspect failed`.
  Without client credentials the caller's token is the credential, and the
  status and body do not change; `active: false` is still `401 Invalid Token`
  either way.
  Clients and gateways retry a `502` more readily than a `401`, and every
  retry spends the same per-instance introspection rate-limit budget.
  **Action:** an alert keyed on `introspect failed` stops firing for this
  case, so alert on the new event; fix the credential, not the retry policy.

- **BREAKING: validation answers a provider failure `502 Bad Gateway`, and
  keeps `500` for the proxy's own (#95 F42, #126).** A provider `5xx` or `429`,
  a `4xx` other than `401`, a `2xx` whose body is not an introspection
  response, a malformed `exp`, a timeout and a network error were all
  `500 Internal Server Error` in 0.6.0. They are now
  `502 {"code":502,"message":"Bad Gateway"}`, logged at error as
  `introspect failed` under `validation.provider_error`, which is what
  injection mode has always answered for the same failures. `500` is kept for
  a thrown value that is not an introspection error — a bug in the proxy, or a
  supplied introspector's own error — logged under
  `validation.unexpected_error`. **Action:** review alerts keyed on
  validation's `500` and retry policies that retry a `502` but not a `500`:
  they now retry against a failing provider, and validation passes no
  `Retry-After` through.

- **BREAKING: validation refuses a redirect from the introspection endpoint
  instead of following it (#95 F43, #123).** A `3xx` from
  `POST /oauth/introspect` is `502 Provider Configuration Error`, logged at
  error as `introspect endpoint redirected` under
  `validation.provider_config_error`, with no challenge. It is not cached, so
  a corrected URL takes effect on the next request. An endpoint that
  redirected on the same origin used to work whenever the target answered
  introspection — typically a trailing-slash rewrite; a cross-origin one, such
  as `http` → `https`, never did — and now fails every request that needs
  introspection. **Action:** set
  `INTROSPECT_URL` to the final URL. Why following was unsafe is under
  Security.

- **BREAKING: validation's `401` carries
  `WWW-Authenticate: Bearer error="invalid_token"` (#95 F29, #114).** RFC 6750
  §3 makes the challenge a MUST on this refusal. It is sent for
  `active: false` and for a provider `401` about the caller's token; the
  status and the body are unchanged, and with `VALIDATION_REALM` set the
  challenge also carries `realm` (see Added). A browser does not prompt on a
  Bearer challenge — only Basic and Digest do — so a client that ignores the
  header sees no difference. Two limits: a browser cannot read the header
  cross-origin, because it is not CORS-safelisted and the proxy sets no
  `Access-Control-Expose-Headers`; and `invalid_token` invites a retry with a
  fresh token, which cannot help when the provider answers `active: false`
  because the token's `aud` does not name the proxy's client. Injection mode
  still sends no challenge. **Action:** none for a client that ignores the
  header; expose it at your edge if a cross-origin browser client must read
  it.

- **BREAKING: neither injection token client follows a redirect (#95 F8,
  #112).** The session grant now refuses a `3xx` from `POST /oauth/token`, as
  the exchange always has:
  `502 {"error":"provider_config_error","error_description":"provider token endpoint redirected (<status>)"}`,
  logged as `injection.provider_config_error` at error, with the provider's
  `Retry-After` passed through. What that replaces depends on the status. A
  same-origin `307` / `308` used to succeed, minting a token at the redirect
  target; that deployment stops working. A cross-origin `307` / `308` was
  `401 session_required`. A `301` / `302` / `303` was usually already a
  `502` — it depended on what the target answered the resulting `GET` — but as
  `provider_unavailable` with `unexpected provider response: 405` (or whatever
  the redirect target answered to a `GET`) — the code and the description
  change, which is what alerts key on, and it is what most affected
  deployments will see. **Action:** set `INJECTION_PROVIDER_ORIGIN`
  (`auth.injection.providerOrigin`) to the origin that answers `/oauth/token`
  itself. If the redirect stays on the same origin — `/oauth/token` to
  `/oauth/token/`, or under a path prefix — the provider or its ingress must
  answer `POST /oauth/token` directly, because `providerOrigin` cannot carry a
  path. Re-key alerts on the code. Why following was unsafe is under
  Security.

- **BREAKING: a session grant succeeds only on a `200` (#95 F38, #124).** Any
  other `2xx` from the token endpoint is
  `502 provider_unavailable`, `unexpected provider response: <status>`, as the
  exchange client already answered. 0.6.0 accepted a `201` that carried a
  token, and refused a `204` as `provider_invalid_response` with a description
  naming a `200` the provider never sent. **Action:** none for a provider that
  answers `200`, as RFC 6749 §5.1 describes.

- **BREAKING: a session grant's `401 invalid_client` is
  `502 provider_config_error`, not `401 session_required` (#95 F47, #120).**
  RFC 6749 §5.2 answers `invalid_client` when the client fails authentication,
  which here means `auth.injection.clientId` is wrong or unregistered; 0.6.0
  told every browser to sign in again, forever, over something signing in
  cannot fix. The `401` body is now read, bounded at 16 KiB, and
  `error: "invalid_client"` is answered
  `502 {"error":"provider_config_error", …}` — the provider's
  `error_description` relayed only when it passes the same check as the
  `400` branch, otherwise `provider rejected the proxy's client (client_id)` —
  with `Retry-After` passed through, and logged as
  `injection.provider_config_error` at error instead of
  `injection.session_unauthorized` at info. Any other `401` — another code, no
  code, a body over the bound or one that cannot be read — is still
  `401 session_required`; auth.provider answers an unauthenticated browser
  session `401 unauthorized`, which stays there. Reading the body has one
  cost: a provider that trickles its `401` body holds the request, and every
  request coalesced onto it, until `INJECTION_TIMEOUT_MS` ends the read, and
  that timeout then lands as `session_required`, logged
  `injection.session_unauthorized` at info — the one provider timeout not
  logged at error. **Action:** correct the client registration if this starts
  appearing; re-key alerts and dashboards on either event.

- **BREAKING: a credential inside provider error text is refused at any
  length, not only from eight characters up (#95 F30, #115).** A deployment
  whose session cookie values are shorter than eight characters sees the
  proxy's own wording where the session path used to relay and log the
  provider's `error_description`; one whose exchange client secret is shorter
  than eight characters sees `invalid_error_code` where the exchange's log
  lines carried the provider's `error`. The status, the `error` code, the
  event and the level are unchanged on every path; only the provider's
  diagnostic is lost. A short cookie costs that caller's own requests; a short
  client secret costs every exchange refusal. **Action:** rotate an
  `INJECTION_EXCHANGE_CLIENT_SECRET` shorter than eight characters. What this
  closes is under Security.

- **BREAKING: log lines carry `requestId` instead of `"x-request-id"`, every
  request, decision and failure line carries an `event`, and a caller-caused
  provider `401` is logged at info (#134, #139).** Both modes'
  `incoming request` lines are `injection.incoming_request` /
  `validation.incoming_request`. Validation's failure lines keep their
  messages and are now:

  | Event | Level | When |
  | --- | --- | --- |
  | `validation.token_unauthorized` | info (was error) | The provider answered `401` about the caller's token. |
  | `validation.provider_config_error` | error | The proxy's own client credentials were refused, or the endpoint redirected. |
  | `validation.provider_error` | error | Any other provider failure (`502 Bad Gateway`). |
  | `validation.unexpected_error` | error | Anything else thrown (`500`). |

  An `x-request-id` header sent to the provider or the upstream is unchanged.
  A query on `*.provider_config_error` or `*.unexpected_error` now matches
  both modes. **Action:** move log queries and alerts from `"x-request-id"`
  to `requestId`. An alert on validation's error-level lines no longer fires
  when the provider refuses a caller's token with a `401`; that line still
  says `introspect failed`, now at info, so an alert on the message alone
  still fires — re-key it on `event`.

- **BREAKING: `auth.validation.introspect.url` must be an absolute `http(s)`
  URL without userinfo, checked at boot (#140).** An `INTROSPECT_URL` that
  carries userinfo, is not a URL, or has any other scheme stops the process
  at boot, with a message that names the key and does not quote the value.
  Such a deployment used to boot and then served only requests carrying no
  Bearer token — `fetch` refuses a URL with credentials on every call, and
  fails to parse a non-URL — answering every request with one `500`; with a `data:`
  URL it admitted every token (see Security). **Action:** set
  `INTROSPECT_URL` to the endpoint's `http(s)` URL with no credential in it,
  and set `CLIENT_ID` / `CLIENT_SECRET` if the introspection request should
  authenticate as the proxy.

- **Validation's failure lines carry the error (#95 F48, #128).** In 0.6.0
  their `error` field was `{}` for a plain `Error` — so a timeout and a
  refused connection wrote the same line — and `{status, name}` for an
  introspection error, with no message. `error` is now an object with `type`, `message`, `stack`,
  `code`, `errno`, `syscall`, `status`, `refusedCredential` and `cause`,
  followed up to five levels, so a network failure shows undici's error and
  the socket's `ECONNREFUSED` beneath it. It is an allowlist; see Security.
  Injection's lines still log a string under `error`, so a query on
  `error.message` matches validation lines only. A supplied `deps.logger` is
  unaffected.

- **With `stripInboundAuthorization` on, an empty inbound `Authorization` is
  stripped like any other (#95 F40, #122).** With the exchange disabled, a
  header that was present but empty (`Authorization:`, or whitespace only,
  which Node trims to empty) reached the upstream. It is now deleted, logged
  as `injection.inbound_authorization_stripped` at warn, and the `action`
  on `injection.no_cookie` / `injection.cookie_rejected` is
  `forward_stripped`. With stripping off it still passes through.

- **An empty inbound `Authorization` that an injected token overwrites is
  logged as an override (#133, #135).** With the exchange disabled it now logs
  `injection.authorization_override` at warn with its `metric`, like any other
  override. The upstream receives the minted token, as before.

- **An empty `Authorization` that reaches the upstream is sent as
  `Authorization`, not `authorization` (#132, #136).** Casing only; the value
  is still empty. The upstream stage re-sets a present `Authorization` in
  canonical casing for upstreams that match header names case-sensitively,
  and it used to skip an empty one. This is the case for validation mode,
  which passes an empty header through, and for injection mode when nothing
  strips or replaces it.

- **`action` on `injection.no_cookie` and `injection.cookie_rejected` names
  what happened: `forward_stripped` when the inbound `Authorization` was
  stripped (#95 F31, #108).** 0.6.0 logged `action: "forward"` while the
  header was being removed, so a dashboard keyed on `action: "forward"` now
  under-counts; add `"forward_stripped"`. Only deployments with
  `stripInboundAuthorization` on are affected. Separately,
  `injection.cookie_rejected`'s message changes on every non-`fallback`
  occurrence, with stripping on or off, from
  `session cookie rejected, forwarding without Authorization` to
  `session cookie rejected, forwarding without a minted Authorization` — a
  client's own header still reaches the upstream unless it is stripped.

- **Provider response bodies are read at a bound (#95 F34, F35, F39; #106,
  #107, #119).** A `200` from the token endpoint is read up to 64 KiB on both
  injection paths; a longer one is `502 provider_invalid_response` instead of
  being buffered. The `error_description` for a `200` that is not a JSON
  object changes from `provider returned 200 with a non-JSON or non-object
  JSON body` to `provider returned 200 with a body that is not a JSON object,
  or is over the size bound`; on the session path a `200` carrying a JSON array
  answered `provider returned 200 without an access_token` and now answers
  the same. Validation reads its `200` up to 64 KiB too; a longer body, or one
  that is not a JSON object, is `502 Bad Gateway`, logged as
  `introspect failed` with `introspect returned 200 with a body that is not a
  JSON object, or is over the size bound` in `error.message`. A leading byte-order mark is accepted on every path,
  including error bodies, whose diagnostic it used to cost. No provider sends
  a legitimate body near the bound.

- Runtime dependency: `zod` 4.6.2 → 4.6.5 (#94).

### Added

- **`VALIDATION_REALM` (`auth.validation.realm`), and a `400` challenge shaped
  by what was sent (#95 F45, #127).** Optional; unset (`null`, or `""` from the
  environment) means no realm. A value must be at most 256 printable ASCII
  characters without `"` or `\` and without surrounding spaces, or boot fails
  naming the key. Set, every challenge carries `realm="…"`. The
  `400 Invalid Token Type` now answers by what was sent: a `Bearer` with no
  usable token (`Bearer`, `Bearer  t`) gets `Bearer error="invalid_request"`,
  and another method (`Basic …`, or a lowercase `bearer`, which the proxy does
  not admit) gets `Bearer realm="…"` when a realm is set and no header
  otherwise, since RFC 6750 §3.1 says a request using an unsupported method
  SHOULD NOT carry an error code. Statuses and bodies are unchanged, and a
  `500` or `502` carries no challenge. For a deployment that sets no realm the
  one change is that a malformed `Bearer` now gets
  `WWW-Authenticate: Bearer error="invalid_request"` on its `400` — the `400`
  counterpart of the BREAKING `401` challenge under Changed; its commit
  carries no breaking marker. **Action:** none; set a realm if your
  clients expect one on every challenge.

- **Validation coalesces concurrent misses on one token into one provider
  call (#95 F6, #116).** Injection mode already did. The first request asks;
  the others are answered by its response or its failure and do not write the
  cache. The coalescing is independent of `INTROSPECT_CACHE_TTL_SEC`: with a
  zero TTL, requests for the same token that overlap still share one call, so
  a burst sees the provider's answer to the first of them. The provider sees
  only the first request's `x-request-id`, and a shared failure is logged once
  for each request it answers. A burst of parallel requests carrying one token
  now spends one call from the per-instance introspection rate limit.

- **Both routers take injectable dependencies — a library seam, not
  operator configuration (#95 F1–F5; #99, #100, #101, #102).**
  `createRouter({ config, deps })` accepts, for injection, `tokenCache`,
  `singleFlight`, `grantClient`, `logger` and — only while the exchange is
  enabled, and refused at construction otherwise —
  `exchange: { client, tokenCache, singleFlight }`; for validation,
  `introspect` and `logger`. Each decision is a function of plain values
  (`decideInjection`, `decideExchange`, `decideValidation`). The introspection
  cache now belongs to the router, so two routers in one process no longer
  share one, and the module-level `clearCache` is gone. A caller that supplies
  a dependency owns its lifecycle and whatever the bundled one guaranteed. The
  session cache key covers the grant context — grant type, token endpoint,
  client, scope and cookie name as well as the cookie value (#95 F33, #113) —
  so one supplied cache can serve routers whose contexts differ; it must still
  be matched on the supplied client, the exchange's client secret and the
  cache policy, none of which is in the key. A supplied grant or exchange
  client's failures are logged by their error code rather than their status,
  and a code outside the declared set is logged as
  `injection.provider_unavailable` / `injection.exchange_provider_unavailable`
  at error (#95 F32, F41; #109, #121).
  The package is private and ships as the Docker image: a deployment
  configures none of this, and the image wires what 0.6.0 did.

- **The cancellation contract is stated and tested (#95 F10, #117).** A
  caller that disconnects does not cancel the provider call:
  `INTROSPECT_TIMEOUT_MS` and `INJECTION_TIMEOUT_MS` are the only
  cancellation, because the request that leaves may be the one others are
  coalesced onto. The call completes, and its result is cached when it is
  cacheable. No behaviour changes; the contract is now on the client
  interfaces and pinned by tests on a real socket.

### Security

- **The introspection URL is checked at boot, and a `data:` URL no longer
  admits every token (#140).** `fetch` answers a `POST` to a `data:` URL with
  the body the URL encodes, so in 0.6.0
  `INTROSPECT_URL=data:application/json,{"active":true}` made validation
  forward every Bearer token without asking anyone. The schema accepted any
  string; it now accepts only an absolute `http(s)` URL without userinfo. See
  the BREAKING entry under Changed for what a refused deployment sets instead.

- **No provider call follows a redirect (#95 F8, F43; #112, #123).** 0.6.0's
  session-grant and introspection clients followed redirects (the exchange
  never did). On the same origin, any redirect carried the session cookie, or
  the introspection request's `Authorization` (the proxy's Basic header, or
  the caller's token), to the path in `Location`, and a `307` / `308` re-sent
  the body too. Across origins `fetch` drops `Authorization` and `Cookie`, but
  a `307` / `308` still re-sends the body — and for introspection the body is
  `token=<the caller's token>`, which reached the other origin. A `301` / `302` / `303`
  on the introspection path became a `GET` of `Location` whose answer was
  read as the introspection response, so a target answering
  `{"active":true}` admitted the token. Both clients now answer a `3xx` as a
  configuration error without sending a second request; see the BREAKING
  entries under Changed.

- **Provider error text is checked for a credential at any length (#95 F30,
  #115).** 0.6.0 refused a credential inside provider-controlled text only
  from eight characters up, and a shorter one only when the whole text was
  that credential; before 0.6.0 there was no check at all. A provider that echoed a short session cookie value inside
  its `error_description` had it relayed in the response and written to the
  log, and a short exchange client secret inside the provider's `error`
  reached the log. Any occurrence is refused now; the cost and the action are
  in the BREAKING entry under Changed.

- **Logged errors pass through an allowlist, and URL userinfo in them is
  redacted however it is written (#95 F48, #128; #140).** Validation's failure
  lines carry the error's text from 0.7.0 on (see Changed). What reaches a
  line is the class, `message`, `stack`, `code`, `errno`, `syscall`,
  `status`, `refusedCredential` and the `cause` chain to five levels; every
  other property is dropped. That is deliberately not pino's
  `errWithCause`, which copies every enumerable property down the chain and
  would have written undici's `HTTPParserError.data` — the provider's
  unparsed response, which can echo the token the proxy just sent. The same
  allowlist now serialises the `err` key the shutdown lines use, where pino's
  own serialiser copied every enumerable property; the shutdown lines the
  proxy writes come out as before. `scheme://user:pass@` in a message or a
  stack is redacted up to the last `@` before the next `/` or the end of the
  line, because `fetch` quotes a URL as it was given: a password containing a
  space, an `@`, a `?` or a `#` is redacted whole. A `/` inside a raw password
  still ends the match early; the boot check above keeps any
  credential-bearing introspection URL out of the process. 0.5.0 and 0.6.0
  logged these errors without their message, so neither wrote such a
  password.

### Fixed

- **Provider bodies the clients answer without reading are released (#95 F28,
  F37; #105, #118).** The introspection client's non-`2xx`, and the session
  grant's `3xx`, `5xx`, unexpected `4xx` and non-`200` `2xx` and the
  exchange's `3xx`, now cancel the body instead of leaving it unread. Within
  undici's 64 KiB read-ahead — every realistic refusal — nothing changes;
  past it an unread body held its socket until garbage collection (thirty
  200 KiB refusals left 27 sockets open on Node 26). Nothing on the wire
  changes.

- **A single-flight whose fetcher throws synchronously is cleared, not pinned
  (#141).** The rejection stayed under its key, so every later call for that
  key got the old error until the process restarted.
  Unreachable from the proxy's own callers, which all pass `async` fetchers;
  reachable by code that uses the single-flight directly.

### Removed

- **`jsonwebtoken` (runtime dependency) and `@types/jsonwebtoken` (#95 F24,
  #104).** Nothing imported them. The proxy verifies no JWT: validation asks
  the provider over RFC 7662, and the exchange submits the assertion to the
  provider, reading only its unverified `iss` and `exp`.

## [0.6.0] — 2026-09-17

### Added

- **Injection mode can exchange an external credential for a first-party
  token (#90).** Opt-in with `auth.injection.exchange.enabled`
  (`INJECTION_EXCHANGE_ENABLED`, `"true"` / `"false"`, default `false`). A
  request that presents `Authorization: Bearer <JWT>` instead of a session
  cookie is submitted to the provider's `POST /oauth/token` as an RFC 7523
  jwt-bearer assertion, and the issued token replaces the header, so only a
  first-party token reaches the upstream. The original credential is never
  forwarded — not on success, refusal, outage or a malformed header — and no
  failure falls back to the session path. The proxy submits the assertion
  unchanged and does not decide trust: whatever auth.provider's
  `AssertionIssuerRegistry` admits for the issuer applies, which covers plain
  RFC 7523 assertions and the ID-JAG profile. It is not RFC 8693 token
  exchange, and it produces no `act` delegation.

  Disabled, injection mode behaves exactly as before, and a configuration
  without the `exchange` block parses as disabled, so upgrading needs no
  action. Turning it on needs:

  - `INJECTION_EXCHANGE_CLIENT_ID` and `INJECTION_EXCHANGE_CLIENT_SECRET`
    (`auth.injection.exchange.clientId` / `clientSecret`). The proxy
    authenticates with `client_secret_basic`, with the RFC 6749 §2.3.1 encoding
    validation mode already uses, and boot fails naming whichever key is
    missing. `INJECTION_EXCHANGE_SCOPE`, `INJECTION_EXCHANGE_AUDIENCE` and
    `INJECTION_EXCHANGE_RESOURCE` are sent only when set.
    `INJECTION_EXCHANGE_ALLOWED_ISSUERS` (whitespace-separated, like
    `INJECTION_SCOPE`; empty = off) is an optional prefilter that refuses an
    unlisted, unverified `iss` before any provider call; in HOCON a list entry
    that is empty or contains whitespace fails boot.
  - The proxy registered at the provider as a confidential client whose
    `allowedGrantTypes` names `urn:ietf:params:oauth:grant-type:jwt-bearer`,
    and listed in `allowedClients` of every issuer entry that names such a
    list. An ID-JAG must carry the proxy's client as its `client_id`.
  - For an issued token that never outlives its assertion, a provider that
    includes [auth.provider#588](https://github.com/o3co/auth.provider/pull/588),
    which caps a jwt-bearer token at the assertion's expiry. Without it the
    token can outlive the assertion at offline validators. The proxy's own
    cache is bounded by the assertion's `exp` either way.

  With the exchange enabled, an inbound `Authorization` is never passed
  through, so `stripInboundAuthorization` has nothing left to strip. The
  request shape decides the path, and neither refusal calls the provider:

  - A session cookie together with any `Authorization` is
    `400 credential_ambiguous`. The cookie counts as present whenever the
    header carries `auth.injection.sessionCookieName`, even in a form the
    cookie grammar check refuses.
  - An `Authorization` that is not `Bearer <JWS compact JWT>` — another
    scheme, an opaque token, a malformed JWT, an empty value — is
    `401 credential_unsupported`.

  A cookie alone, or no credential, takes the existing path. Exchange
  refusals use the session path's `{ error, error_description }` shape:
  `401 credential_rejected` (an `iss` outside `allowedIssuers`, or provider
  `invalid_grant`), `403 exchange_not_permitted` (`invalid_scope`,
  `invalid_target`, `unauthorized_client`), and `502` with
  `provider_config_error` (provider `401`, any other `400`, or a redirect),
  `provider_unavailable` (`5xx` / `429` with `Retry-After` passed through,
  network error, timeout) or `provider_invalid_response` (no `access_token`,
  or a `token_type` other than `Bearer`, such as `DPoP`). Each outcome is
  logged as an `injection.exchange_*` event; `exchange_credential_ambiguous`
  and `exchange_not_permitted` are at warn, and the ambiguous case carries
  `metric: auth_proxy_injection_exchange_credential_ambiguous`. The assertion,
  the issued token, the client secret and the unverified `iss` are never
  logged.

  A successful exchange is cached per instance in its own cache and
  single-flight, never shared with the session cache, but sized and timed by
  the same `auth.injection.tokenCache` settings and `timeoutMs`:
  `maxEntries` applies to each cache separately. An entry expires at
  `min(sent + ttlSeconds, sent + expires_in, assertion exp) - safetyMarginSeconds`,
  where `sent` is the instant the token request went out. An assertion
  without `exp` is not cached, and failures are never cached. The proxy keeps
  no rate-limit budget of its own: each token request the exchange sends — one
  per cache miss, after concurrent identical requests are coalesced — reaches
  the provider's `/oauth/token` and counts against the provider's `token`
  rate limit, as a session grant does, so size that budget for the proxy's
  traffic.

- **An ID-JAG is not replay-checked while its exchange is cached.** The
  provider accepts each ID-JAG `jti` once, when the assertion is submitted,
  and a cache hit submits nothing. Within the cache lifetime, whoever
  presents the same assertion is served the cached token. Treat the
  assertion as a bearer credential for that window, which
  `tokenCache.ttlSeconds` bounds. After the entry expires, or at another
  proxy instance, the same ID-JAG is a replay the provider refuses
  (`401 credential_rejected`), and the client must obtain a fresh one.
  Expiry bounds do not propagate revocation either: revoking the external
  credential, its issuer's registration or the proxy's client reaches
  neither a token already issued nor a result cached within that lifetime.

### Security

- **The exchange client does not follow redirects.** A token endpoint that
  answers with a redirect gets `502 provider_config_error`, so the
  assertion and the client secret are never re-sent to another location.

- **Provider-controlled error text is validated before it is logged or
  returned.** On the session path, a provider `400` other than
  `invalid_grant` had its `error_description` relayed verbatim as the
  `provider_config_error` description, in the response and in the log, so a
  provider that echoed the session cookie put it in both. The description is
  now used only when it is a well-formed RFC 6749 `error_description`: the
  RFC charset, at most 256 characters, nothing JWT-shaped, and not containing
  the session cookie value. Otherwise the existing generic
  `provider rejected proxy configuration (client_id or scope)` is returned. A
  client or alert that matched on a provider's own wording there may now see
  the generic one. The exchange logs the provider's `error` code only when
  it has that shape (no whitespace, at most 64 characters, nothing
  JWT-shaped, not echoing the assertion or client secret), records
  `invalid_error_code` otherwise, and never logs `error_description`.
  Provider error bodies are read up to 16 KiB on both paths; a longer body
  is abandoned and treated as having no diagnostic.

### Fixed

- **A slow provider could make a cached session token outlive the token
  itself.** The session cache lifetime,
  `min(ttlSeconds, expires_in) - safetyMarginSeconds`, was counted from when
  the grant response arrived. `expires_in` runs from issuance, so a slow
  response pushed the entry past the token's real expiry by the whole
  response time, and the proxy went on injecting an expired token. The
  lifetime is now counted from the instant the grant request was sent, and a
  grant whose response arrives after that point is not cached. Behaviour at
  normal latency is unchanged. The exchange cache uses the same anchor.

### Changed

- Runtime dependency: `zod` 4.5 → 4.6 (#87). Development-only, with no effect
  on the built proxy: `vitest` 4 → 5 (#88), `@biomejs/biome` 2.5.11 → 2.5.13
  and `@types/node` 26.4 → 26.5 (#86).

## [0.5.1] — 2026-09-06

### Fixed

- **The `graceful shutdown: complete` line could say `reason: "drained"` next
  to a non-zero exit code.** When cleanup timed out or failed it set the exit
  code but not the reason, so the one line an operator alerts on contradicted
  itself. `reason` now names whatever decided the exit code
  (`cleanup-timeout` / `cleanup-failed`) and the drain outcome keeps its own
  `drain` key, so the shape stays stable and neither fact is lost. Introduced in
  0.5.0; found reviewing the same code in
  [auth.provider#511](https://github.com/o3co/auth.provider/pull/511).

- The `exit` option's doc said it defaults to `process.exit` after the default
  became `deferExit`.

## [0.5.0] — 2026-09-06

### Security

- Introspection cache entries and positive responses respect the token expiration, including expiration during the provider call. TTL zero bypasses caching.
- Validation rejects sender-constrained tokens on its Bearer-only path.
- Injection maps a rejected session grant (`400 invalid_grant`) to `401 session_required` instead of a proxy configuration error.

### Fixed

- **Graceful shutdown had no drain deadline, so SIGTERM could never complete on
  its own.** `gracefulShutdown` came from `@o3co/auth.utils@0.0.4`, which called
  `server.close()` with no timeout: one stuck in-flight request meant the
  process waited forever and the orchestrator's SIGKILL cut it down mid-flight —
  the opposite of a graceful shutdown, arriving precisely under the load that
  produces a stuck request. Shutdown now drains for `drainTimeoutMs` (default
  10s, size it below the orchestrator's kill grace period), then force-closes
  the remaining connections and exits non-zero so a truncated drain is
  distinguishable from a clean one. A `close` that reports a failure is no
  longer reported as a clean drain, and a cleanup failure is logged through the
  app logger rather than `console.error` — one bare line in a service whose
  every other line is NDJSON. `cleanup` is itself bounded by `cleanupTimeoutMs`
  (defaulting to `drainTimeoutMs`), so a dispose that never settles cannot
  replace the wedge it was meant to remove, and the process yields the loop
  once before exiting so a buffered log destination can flush the lines that
  say why. `auth.provider` reached the same conclusion for
  the same code in its issue #290.

- **The deployed proxy emitted console lines, not NDJSON.** `auth.utils` took
  `pino` as an *optional* peer and silently fell back to `console` when the
  import failed; this repo satisfied that peer from **devDependencies**, and the
  Dockerfile runs `pnpm prune --prod` before copying `node_modules` into the
  runtime stage. Every production log line was therefore a `[proxy] ...` console
  write that no aggregator parses — and no local run showed it, because dev
  installs kept pino present. `pino` is a direct runtime dependency now.

### Changed

- **`@o3co/auth.utils` is no longer a dependency.** Its five helpers
  (`createLogger`, `gracefulShutdown`, `createHealthcheckRouter`,
  `extractBearerToken`, `createRequestIdMiddleware`) now live in this
  repository, each with its own tests. This proxy was the package's only
  full-surface consumer: `auth.provider` had already moved its shutdown out
  (#290) and the verifier its logger (#107), both after finding defects that a
  shared pre-1.0 utility made hard to see from the code they deploy.

  The liveness path is the clearest case for the move. `auth.utils` defaulted to
  `/healthcheck` while this proxy, the provider and (since its 0.7.0) the
  verifier all answer on `/_healthcheck` — the shared default was itself the
  source of the divergence it was meant to prevent. Behaviour is otherwise
  unchanged: the Bearer grammar, the request-id reuse rule and the healthcheck
  path and body are the ones the proxy already shipped, now pinned by tests
  here.

## [0.4.0] — 2026-09-04

### Security

- Injection mode refuses session cookie values outside the RFC 6265 §4.1.1
  `cookie-value` grammar (#23). The extracted value is interpolated verbatim
  into the outbound `Cookie` header of the session grant call, and undici /
  `http.validateHeaderValue` reject only CR/LF/NUL, CTLs/DEL and code points
  above 0xFF — so a value carrying a comma, whitespace, DQUOTE, backslash or a
  latin-1 byte reached the provider unchanged and could malform the header or
  smuggle a second cookie-pair. A non-conforming value is now refused: the
  request is forwarded without `Authorization` and the provider is not called
  (the refusal is logged as `injection.cookie_rejected`, see Fixed below).

  A value wrapped in one DQUOTE pair is accepted and forwarded with the quotes
  preserved — user agents echo the provider's `Set-Cookie` bytes opaquely
  (§5.2), so the provider's own parser is the right place to interpret them. A
  DQUOTE anywhere else (interior or unbalanced) is refused, and an empty quoted
  value is refused like an empty bare value.
- `auth.injection.sessionCookieName` is validated at boot against the RFC 6265
  §4.1.1 `cookie-name` grammar (#75) — an RFC 9110 `token`, i.e. one or more
  of `` !#$%&'*+-.^_`|~ ``, digits and letters. The name is interpolated
  verbatim into the outbound `Cookie` header of the session grant call, and the
  schema accepted any non-empty string, so `"sid "` or `"a=b"` (a typo, or a
  copy-pasted `name=value`) malformed that header, or smuggled a second
  cookie-pair, on every request. Such a name is now a configuration error at
  startup whose message names the key.

### Fixed

- The session cookie value is no longer trimmed before the cookie-octet check
  (#23). `extractCookie` trimmed whitespace after `=`, normalising `sid= abc`
  and `sid=\tabc` into valid outbound values even though whitespace is outside
  `cookie-octet`. RFC 6265 §4.2.1 allows whitespace only as the SP after `;`
  (plus OWS at the header ends), so the cookie-pair token and the name are now
  trimmed of OWS only (SP / HTAB — `String.prototype.trim` would also strip a
  latin-1 NBSP) and the value is taken verbatim: `sid= abc` fails the grammar
  and is refused, while `a=1;  sid=abc ; b=2` still yields `abc`.
- A session cookie the proxy refuses to forward is logged as
  `injection.cookie_rejected` at warn instead of `injection.no_cookie` at debug
  (#73). Both cases forward the request without `Authorization` and skip the
  provider, but a header that never carried the cookie is an ordinary anonymous
  request, while one that carried it in a refused form points at a misbehaving
  client or a provider issuing cookies outside the grammar. The event carries
  the request id, a bounded `reason` class — `empty` (`sid=` / `sid=""`),
  `quoting` (a DQUOTE anywhere other than one surrounding pair) or `grammar` (a
  character outside `cookie-octet`) — an `action` (`forward`: the request went
  upstream anonymously; `fallback`: a later same-name pair was used, see #74)
  and the `metric: auth_proxy_injection_cookie_rejected` hint that
  `injection.authorization_override` already uses. The cookie bytes are never
  logged. Operators should treat a sustained rate of this event as a signal to
  look at the client or the provider's `Set-Cookie`; `injection.no_cookie`
  stays at debug for the absent case. The proxy has no metrics endpoint, so the
  log line is the deliverable.
- The first well-formed same-name pair wins (#74). A malformed pair aborted the
  scan, so `sid=bad,val; sid=good` was refused although a usable pair
  followed — and user agents may legitimately send two same-name pairs (RFC
  6265 §5.4 orders them by path, then creation time). The malformed pair is now
  skipped (and logged as above with `action: "fallback"`) and `good` is
  exchanged; `sid=good; sid=bad,val` still yields `good`; when every same-name
  pair is malformed the request is forwarded anonymously with the first pair's
  `reason`. Per-pair OWS trimming and the verbatim value semantics from #23 are
  unchanged.

### Changed

- The router cache-expiry test drives a faked clock instead of sleeping (#24).
  It slept a real 1.1 s with `ttlSeconds=1` / `safetyMarginSeconds=0`, adding
  wall-clock time to every run and leaving 100 ms of slack under CI load. Cache
  expiry is decided purely from `Date.now()`, so only `Date` is faked
  (`vi.useFakeTimers({ toFake: ["Date"] })`), leaving `setTimeout` & co. real so
  supertest's HTTP round trips are untouched. The case keeps the default TTL
  (55 s effective), asserts a hit at 30 s and a re-fetch at 60 s, and runs in
  about 3 ms.
- Release workflow: a tag with a semver pre-release suffix (`vX.Y.Z-rc.1`) is
  published as a GitHub pre-release (#76). `softprops/action-gh-release` ran
  without a `prerelease` input, so such a tag would have been marked the latest
  full release; a step now derives the flag from the tag name and nothing else
  in the workflow changes.

## [0.3.0] — 2026-09-03

### Security

- Validation mode rejects introspection responses that violate RFC 7662
  (#26). `active` must be a boolean: a `200` whose body is not JSON, not an
  object, or carries a non-boolean `active` is treated as a provider error
  (502 at the introspection boundary, answered to the caller as 500) instead
  of passing through a truthy check. Before, `{"active":"false"}` was read
  as active and the request was forwarded upstream.

### Changed

- Provider calls use Node's built-in `fetch` instead of axios (#26).
  Timeouts are `AbortSignal.timeout` with the existing
  `INTROSPECT_TIMEOUT_MS` / `INJECTION_TIMEOUT_MS`; network errors and
  timeouts surface as `provider_unavailable` (502) in injection mode and as
  500 in validation mode. Built-in `fetch` does not read `HTTP_PROXY` /
  `HTTPS_PROXY` / `NO_PROXY`, which axios honoured — a deployment that
  reached the provider through an egress proxy via those variables needs
  `NODE_USE_ENV_PROXY=1` (Node 24) or a direct route.
- A `200` with a malformed body is a provider error, not an auth decision:
  injection mode answers `provider_invalid_response` (502), validation mode
  answers 500. Before, a non-JSON `200` in validation mode was coerced into
  `401 Invalid Token`.
- Runtime dependencies: `@o3co/ts.hocon` 0.1 → 1.x, `@o3co/auth.utils`
  0.0.2 → 0.0.4, `cross-env` 7 → 10, `zod` 4.3 → 4.5.
- Build: `pnpm-lock.yaml` is committed and the `Dockerfile` installs with
  `--frozen-lockfile`, pinning pnpm through `corepack prepare`. The image
  build needs the lockfile in its context.

### Removed

- `axios` (runtime dependency).

## [0.2.0] — 2026-04-24

### Added

- Injection mode: translates session cookies into Bearer tokens for upstream
  services. Enables OWASP Token Handler Pattern — browsers never hold access
  tokens. Select with `auth.mode = "injection"`.
- `auth.injection.*` configuration section: provider origin, client_id, scope,
  session cookie name, token cache settings, safety margin, timeout.
- Single-flight request coalescing: concurrent cache misses on the same
  session result in a single provider call.
- Configurable safety margin for token cache expiry
  (`auth.injection.tokenCache.safetyMarginSeconds`, default 5s).

### Changed

- Configuration restructured: `auth` now uses a discriminated union on
  `auth.mode`. Existing `auth.client.*` and `auth.introspect.*` paths move
  under `auth.validation.*`. Environment variables (`CLIENT_ID`,
  `INTROSPECT_URL`, etc.) are unchanged.
- `auth.mode` is now required — must be set explicitly to `"validation"`
  or `"injection"`. Omission or typos cause startup failure.
- `providerOrigin` (injection mode) validates as origin-only: no path,
  query, fragment, userinfo; http or https only.
