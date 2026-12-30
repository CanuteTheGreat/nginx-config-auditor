# nginx-config-auditor

A small, free, stdlib-only Python 3 static analyzer for nginx configuration.
No network calls, no dependencies, read-only. It parses the config the way
nginx does (blocks, quoting, `include` with globs) and audits the **merged
tree**, so a header or TLS setting that lives in an included snippet counts
for every server that includes it. Point it at `nginx.conf`, a directory, a
saved `nginx -T` dump, this host's nginx, or a running Docker container.

| Finding | Severity |
|---|---|
| `autoindex on` (directory listing) | HIGH |
| weak TLS protocols (SSLv2/3, TLSv1, TLSv1.1) in `ssl_protocols` | HIGH |
| weak cipher tokens (RC4, DES, 3DES, MD5, EXPORT, LOW, NULL, ADH/AECDH, PSK) enabled in `ssl_ciphers`, and anonymous suites that aliases like `HIGH`/`ALL` pull in when the string also lowers `@SECLEVEL=0` | HIGH |
| **alias traversal**: `location /static` (no trailing slash) with `alias /srv/static/` | HIGH |
| missing security headers per server (HSTS on TLS servers, X-Content-Type-Options, X-Frame-Options, CSP, Referrer-Policy), with http-level headers inherited exactly as nginx inherits them | MEDIUM |
| **`add_header` redefinition**: a location with its own `add_header` silently drops every inherited header | MEDIUM |
| `valid_referers none`, `proxy_set_header Host $http_host` (Host spoofing), `$uri`/`$document_uri` in response headers or redirects (header splitting), unanchored `$http_origin`/`$http_referer` regexes | MEDIUM |
| `root` / `alias` pointing at `/` | MEDIUM |
| security header without `always` (not sent on 4xx/5xx), HSTS max-age under 180 days, multi-line header values | LOW |
| `server_tokens` on/unset, `ssl_prefer_server_ciphers off`, missing `ssl_dhparam`, custom `Server` header | LOW |
| plaintext `proxy_pass`, SSI, `auth_basic_user_file`, no HTTP/2, includes that match nothing, `.conf` files nginx.conf never includes | INFO |

The header-inheritance, alias, referer, Host, header-splitting and origin checks are the
same classes of problems [gixy](https://github.com/yandex/gixy) looks for.

## Install

```sh
pipx install nginx-config-auditor                                                              # from PyPI; puts `nginx-config-auditor` on PATH
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/nginx-config-auditor.git        # or straight from the source: the latest release branch
pipx install git+https://git.canutethegreat.com/CanuteTheGreat/nginx-config-auditor.git@v2.1.0  # a pinned release
brew install canutethegreat/errant-tools/nginx-config-auditor   # after: brew tap canutethegreat/errant-tools https://git.canutethegreat.com/CanuteTheGreat/homebrew-errant-tools
scoop install errant-tools/nginx-config-auditor                 # after: scoop bucket add errant-tools https://git.canutethegreat.com/CanuteTheGreat/scoop-errant-tools
```

Or download the single file (stdlib-only Python 3.8+) and run it directly:
`curl -fsSLO https://errant.solutions/downloads/nginx-config-auditor.py && python3 nginx-config-auditor.py --help`.
Every [release](https://git.canutethegreat.com/CanuteTheGreat/nginx-config-auditor/releases) has a changelog, the wheel, the sdist and a `SHA256SUMS` file.
The checksums are signed (`SHA256SUMS.asc`). Verify: `gpg --verify SHA256SUMS.asc SHA256SUMS` (key: https://errant.solutions/signing-key.asc, fingerprint `5439 3549 39B9 C055 2A68  E9BB E323 A6A3 AC0A 6506`, also in `keys/release-signing.asc`).

## Usage

```
nginx-config-auditor /etc/nginx/nginx.conf          # follows every include
nginx-config-auditor /etc/nginx/                    # nginx.conf there if present, else each *.conf on its own
sudo nginx-config-auditor --local                   # runs `nginx -T` and audits exactly what nginx loaded
nginx -T | nginx-config-auditor --dump -            # or a saved dump file
nginx-config-auditor --docker my-nginx-container    # `nginx -T` inside it (docker cp of /etc/nginx as fallback)
nginx-config-auditor /etc/nginx/ --json --min-severity medium   # upper case works too
nginx-config-auditor /etc/nginx/ --fail-on medium   # CI gate
```

## Options

| Option | Meaning |
|---|---|
| `PATH`, `--local`, `--dump FILE`, `--docker CONTAINER` | the target: exactly one of them (no arguments at all prints the help and exits 2) |
| `--json` | one JSON document on stdout instead of text |
| `-q`, `--quiet` | nothing on stdout, only the exit code (and errors on stderr) |
| `--min-severity LEVEL` | only show findings at or above `high`, `medium`, `low` or `info` (any case; default `info`). It only filters the output, the exit code looks at every finding |
| `--fail-on LEVEL` | `high` (default), `medium`, `low` or `never`: exit 1 when a finding is at that severity or worse, `never` always exits 0 for findings. INFO findings never fail. There are no older value names to map: the values are the same as before 2.1.0 |

This tool reads local files, `nginx -T` and `docker`; it opens no network connection, so it has no timeout option.
Typos are caught (`did you mean ...?`) and options cannot be abbreviated.

## Exit codes and JSON output

Exit codes (same convention as every Errant Solutions tool), per the shared contract in
[docs/CLI-CONTRACT.md](docs/CLI-CONTRACT.md):

| Code | Meaning |
|---|---|
| 0 | no finding at or above `--fail-on` (default `high`) |
| 1 | at least one |
| 2 | usage error, nothing to scan, a parse error, or `nginx -T`/docker failed (legacy: these were always 2 here, so they stay 2 instead of the contract's 3; legacy codes are removed in the next major version, not before 2027-07-01) |
| 3 | unexpected internal error (one `error:` line on stderr, never a traceback) |

Every error is one line on stderr: `nginx-config-auditor: error: <what happened> (<what to do>)`.

`--json` prints exactly one JSON object: `schema_version` (1), `tool`, `version`, `exit_code` and
`results` (the list of findings). Since 2.0.0 the findings are under `results`; before that the
output was the bare list. The JSON Schema is [schema/nginx-config-auditor.schema.json](schema/nginx-config-auditor.schema.json).
`--quiet` (`-q`) prints nothing on stdout, so only the exit code (and errors on stderr) remain.
Errors always go to stderr.

## Limitations

- It flags patterns, it does not prove exploitability: every HIGH/MEDIUM finding is worth a
  human look.
- Relative `include` paths are resolved against the directory of the file you point it at
  (nginx uses its configured prefix); `--local`/`--dump` avoid the question entirely.
- `*_by_lua_block` bodies are skipped, not parsed.

## License

MIT

## Tests

`tests/` exercises every option and check end-to-end (fixtures validated by real `nginx -t`, plus `--docker` against a real nginx container) in Forgejo CI on
Python 3.8 and current Python; `sh ci/run-tests.sh 3.13` reproduces it locally (needs docker).
