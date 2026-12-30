#!/usr/bin/env python3
"""
nginx-config-auditor: a small, free, stdlib-only static analyzer for nginx configuration.

It parses the config the way nginx does (blocks, quoting, `include` with globs) and checks
the merged tree per server and per location. Read-only: never modifies a file it scans.
Run `nginx-config-auditor --help` for the options, examples and exit codes; the checks are
listed in the README.
"""
__version__ = "2.1.0"

import argparse
import fnmatch
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}

WEAK_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}
WEAK_CIPHER_TOKENS = [
    "RC4", "DES", "3DES", "MD5", "EXPORT", "EXP", "LOW", "NULL", "aNULL", "eNULL", "ADH", "AECDH", "PSK",
]
SECURITY_HEADERS = [
    "Strict-Transport-Security",
    "X-Content-Type-Options",
    "X-Frame-Options",
    "Content-Security-Policy",
    "Referrer-Policy",
]
SPLITTING_VARS = ("$uri", "$document_uri", "$path_info", "${uri}", "${document_uri}")
RAW_BLOCKS = re.compile(r"_by_lua_block$|^perl_set$|_by_njs_block$")


class ParseError(ValueError):
    pass


# --------------------------------------------------------------------------- parsing

def strip_comments(text):
    """Remove '#' comments, honouring single/double quotes (a '#' inside a
    quoted string is data, not a comment). Line structure is preserved."""
    out = []
    quote = None
    i = 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and i + 1 < len(text):
                out.append(text[i:i + 2])
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "\"'":
            quote = c
        elif c == "#":
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def tokenize(text):
    """Yield (token, line, kind) with kind in {'word', 'quoted', '{', '}', ';'}."""
    i, n, line = 0, len(text), 1
    while i < n:
        c = text[i]
        if c == "\n":
            line += 1
            i += 1
        elif c.isspace():
            i += 1
        elif c == "#":
            while i < n and text[i] != "\n":
                i += 1
        elif c in "{};":
            yield c, line, c
            i += 1
        elif c in "\"'":
            q, j, buf, start = c, i + 1, [], line
            while j < n and text[j] != q:
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j + 1] if text[j + 1] in "\"'\\" else text[j:j + 2])
                    j += 2
                    continue
                if text[j] == "\n":
                    line += 1
                buf.append(text[j])
                j += 1
            if j >= n:
                raise ParseError("unterminated quoted string starting on line %d" % start)
            yield "".join(buf), start, "quoted"
            i = j + 1
        else:
            j, buf = i, []
            while j < n and not text[j].isspace() and text[j] not in ";\"'":
                if text[j] == "{":
                    if j > i and text[j - 1] == "$":      # ${var}
                        k = text.find("}", j)
                        if k < 0:
                            break
                        buf.append(text[j:k + 1])
                        j = k + 1
                        continue
                    break
                if text[j] == "}":
                    break
                if text[j] == "\\" and j + 1 < n:
                    buf.append(text[j:j + 2])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            yield "".join(buf), line, "word"
            i = j


def _skip_raw_block(text_tokens):
    depth = 1
    for tok, _, kind in text_tokens:
        if kind == "{":
            depth += 1
        elif kind == "}":
            depth -= 1
            if depth == 0:
                return


def parse(text, path):
    """Parse one file into a list of nodes {name, args, line, file, block}."""
    tokens = iter(tokenize(text))

    def block(depth):
        nodes, cur = [], None
        for tok, line, kind in tokens:
            if kind == "}":
                if cur:
                    raise ParseError("%s:%d: missing ';' before '}'" % (path, line))
                if depth == 0:
                    raise ParseError("%s:%d: unexpected '}'" % (path, line))
                return nodes
            if kind == ";":
                if cur:
                    nodes.append(cur)
                cur = None
                continue
            if kind == "{":
                if not cur:
                    raise ParseError("%s:%d: block without a directive name" % (path, line))
                if RAW_BLOCKS.search(cur["name"]):
                    _skip_raw_block(tokens)
                    cur["block"] = []
                else:
                    cur["block"] = block(depth + 1)
                nodes.append(cur)
                cur = None
                continue
            if cur is None:
                cur = {"name": tok, "args": [], "line": line, "file": path, "block": None}
            else:
                cur["args"].append(tok)
        if depth:
            raise ParseError("%s: unexpected end of file, a '{' is not closed" % path)
        if cur:
            raise ParseError("%s: unexpected end of file, missing ';'" % path)
        return nodes

    return block(0)


class Source:
    """Where included files come from: the filesystem, or the file map of an `nginx -T` dump."""

    def __init__(self, files=None):
        self.files = files  # {path: text} or None for the real filesystem
        self.read = []

    def text(self, path):
        if self.files is not None:
            return self.files[path]
        with open(path, "r", errors="replace") as fh:
            return fh.read()

    def glob(self, pattern):
        if self.files is not None:
            return sorted(p for p in self.files if fnmatch.fnmatch(p, pattern))
        return sorted(glob.glob(pattern))


def load(path, source, base_dir, findings, depth=0, stack=()):
    """Parse path and splice every `include` in place."""
    if depth > 32 or path in stack:
        findings.append(_f(path, None, "MEDIUM", "include_loop", "include loop or nesting deeper than 32 levels"))
        return []
    source.read.append(path)
    nodes = parse(source.text(path), path)
    return _expand(nodes, source, base_dir, findings, depth, stack + (path,))


def _expand(nodes, source, base_dir, findings, depth, stack):
    out = []
    for n in nodes:
        if n["name"] == "include" and n["block"] is None and n["args"]:
            pattern = n["args"][0]
            if not os.path.isabs(pattern):
                pattern = os.path.join(base_dir, pattern)
            matches = source.glob(pattern)
            if not matches and not glob.has_magic(pattern):
                findings.append(_f(n["file"], n["line"], "INFO", "include_missing",
                                   "include %s matches no file (nginx -t would fail)" % n["args"][0]))
            for m in matches:
                try:
                    out.extend(load(m, source, base_dir, findings, depth + 1, stack))
                except OSError as e:
                    findings.append(_f(n["file"], n["line"], "INFO", "include_unreadable", "cannot read %s: %s" % (m, e)))
            continue
        if n["block"] is not None:
            n["block"] = _expand(n["block"], source, base_dir, findings, depth, stack)
        out.append(n)
    return out


def parse_dump(text):
    """Split `nginx -T` output into {path: text} (first file = the main config)."""
    files, order, cur = {}, [], None
    for line in text.splitlines(keepends=True):
        m = re.match(r"# configuration file (.+):\s*$", line)
        if m:
            cur = m.group(1)
            files[cur] = ""
            order.append(cur)
        elif cur is not None:
            files[cur] += line
    if not order:
        raise ParseError("not an `nginx -T` dump (no '# configuration file ...:' headers)")
    return files, order[0]


# --------------------------------------------------------------------------- checks

def _f(path, line, sev, rule, msg):
    return {"file": path, "line": line, "severity": sev, "rule": rule, "message": msg}


# OpenSSL cipher-string aliases that include ANONYMOUS suites (no server authentication: anyone on
# the path can intercept) unless a "!aNULL" (or narrower "!ADH"/"!AECDH") removes them. ADH =
# anonymous DH suites, AECDH = anonymous ECDH suites. OpenSSL >= 1.1.0 refuses anonymous suites at
# its default security level, so they are only live when the string also says @SECLEVEL=0.
# Measured with `openssl ciphers` (OpenSSL 3.0); tests/test_accuracy.py checks every entry against
# a real nginx handshake.
_BOTH, _ADH, _AECDH = frozenset({"ADH", "AECDH"}), frozenset({"ADH"}), frozenset({"AECDH"})
ANON_ALIASES = {
    "ALL": _BOTH, "HIGH": _BOTH, "COMPLEMENTOFDEFAULT": _BOTH, "COMPLEMENTOFALL": _AECDH, "FIPS": _BOTH,
    "ANULL": _BOTH, "ADH": _ADH, "AECDH": _AECDH, "DH": _ADH, "KDHE": _ADH, "KEDH": _ADH,
    "ECDH": _AECDH, "KECDHE": _AECDH, "KEECDH": _AECDH, "AES": _BOTH, "AES128": _BOTH, "AES256": _BOTH,
    "AESGCM": _ADH, "CAMELLIA": _ADH, "CAMELLIA128": _ADH, "CAMELLIA256": _ADH, "SHA": _BOTH, "SHA1": _BOTH,
    "SHA256": _ADH, "SSLV3": _ADH, "TLSV1": _AECDH, "TLSV1.0": _AECDH, "TLSV1.2": _ADH,
    "ENULL": _AECDH, "NULL": _AECDH,
}


def _anon_of(token):
    """Anonymous suite families a positive cipher-string token enables ('A+B' = intersection)."""
    fams = None
    for part in token.split("+"):
        up = part.upper()
        if up.startswith("ADH-"):
            f = _ADH
        elif up.startswith("AECDH-"):
            f = _AECDH
        else:
            f = ANON_ALIASES.get(up, frozenset())
        fams = f if fams is None else fams & f
    return fams or frozenset()


def weak_cipher_hits(cipherspec):
    """Weak ciphers actually ENABLED by an OpenSSL cipher string. Excluded
    entries ("!aNULL", "-MD5") are the fix, not the problem -- the stock
    `HIGH:!aNULL:!MD5` must not be reported as weak -- but with @SECLEVEL=0,
    aliases like `HIGH` or `ALL` enable anonymous suites, and that is reported."""
    hits = []
    anon, banned, seclevel0 = set(), set(), False
    for tok in cipherspec.strip("\"'").replace(",", ":").replace(" ", ":").split(":"):
        if tok.upper().replace(" ", "") == "@SECLEVEL=0":
            seclevel0 = True
        if not tok or tok.startswith("@"):
            continue
        if tok[0] in "!-":
            fams = _anon_of(tok[1:])
            anon -= fams
            if tok[0] == "!":
                banned |= fams
            continue
        tok = tok.lstrip("+")
        anon |= _anon_of(tok) - banned
        parts = set(tok.split("-")) | {tok}
        for weak in WEAK_CIPHER_TOKENS:
            matched = weak in parts or (weak == "3DES" and "CBC3" in tok)
            if matched and weak not in hits:
                hits.append(weak)
    if seclevel0 and anon and not any(h in hits for h in ("aNULL", "ADH", "AECDH")):
        hits.append("anonymous (%s) suites: @SECLEVEL=0 plus an alias without !aNULL" % "/".join(sorted(anon)))
    return hits


def walk(nodes):
    for n in nodes:
        yield n
        if n["block"]:
            yield from walk(n["block"])


def headers_at(nodes):
    """add_header directives directly at this level: {lower name: node}."""
    return {n["args"][0].lower(): n for n in nodes if n["name"] == "add_header" and n["args"]}


def check_directives(tree, add):
    http2_directive = any(n["name"] == "http2" and n["args"][:1] == ["on"] for n in walk(tree))
    for n in walk(tree):
        name, args, line, path = n["name"], n["args"], n["line"], n["file"]
        a0 = args[0] if args else ""
        if name == "server_tokens" and a0.lower() == "on":
            add(path, line, "LOW", "server_tokens", "server_tokens on; leaks nginx version in headers/error pages")
        elif name == "autoindex" and a0.lower() == "on":
            add(path, line, "HIGH", "autoindex", "autoindex on; exposes directory listing")
        elif name == "ssl_protocols":
            weak = [p for p in args if p in WEAK_PROTOCOLS]
            if weak:
                add(path, line, "HIGH", "ssl_protocols", f"weak TLS/SSL protocol(s) enabled: {', '.join(weak)}")
        elif name == "ssl_ciphers":
            hits = weak_cipher_hits(" ".join(args))
            if hits:
                add(path, line, "HIGH", "ssl_ciphers", f"weak cipher token(s) present in ssl_ciphers: {', '.join(hits)}")
        elif name == "ssl_prefer_server_ciphers" and a0.lower() == "off":
            add(path, line, "LOW", "ssl_prefer_server_ciphers", "ssl_prefer_server_ciphers off; client can pick weak cipher order")
        elif name == "proxy_pass" and a0.startswith("http://"):
            add(path, line, "INFO", "proxy_pass_plaintext", "proxy_pass targets plain http:// backend (fine if backend is "
                                                             "same-host/internal, verify network path)")
        elif name == "listen" and "ssl" in args and "http2" not in args and not http2_directive:
            add(path, line, "INFO", "listen_no_http2", "listen ... ssl without http2 -- consider enabling HTTP/2 for perf "
                                                        "(not a security issue)")
        elif name in ("root", "alias") and a0 == "/":
            add(path, line, "MEDIUM", "root_alias_slash", f"{name} / ; serves entire filesystem root -- almost certainly unintended")
        elif name == "add_header" and a0.lower() == "server":
            add(path, line, "LOW", "custom_server_header", "manually setting Server header -- double-check it's not leaking version info")
        elif name == "ssi" and a0.lower() == "on":
            add(path, line, "INFO", "ssi_enabled", "SSI (Server Side Includes) enabled -- only a risk if untrusted users can "
                                                   "upload content served by this block")
        elif name == "auth_basic_user_file":
            add(path, line, "INFO", "auth_basic_present", "auth_basic_user_file configured -- verify the htpasswd file uses "
                                                          "bcrypt, not crypt/MD5")
        elif name == "add_header" and a0.lower() == "strict-transport-security" and len(args) > 1:
            m = re.search(r"max-age=\"?(\d+)", args[1], re.I)
            if not m or int(m.group(1)) < 15552000:
                add(path, line, "LOW", "hsts_short", "Strict-Transport-Security max-age is under 180 days "
                                                     "(recommended >= 15552000, 31536000 for preload)")
        elif name == "valid_referers" and "none" in args:
            add(path, line, "MEDIUM", "valid_referers_none", "valid_referers includes 'none': requests without a Referer "
                                                            "pass the check, so it doesn't protect anything on its own")
        elif name == "proxy_set_header" and a0.lower() == "host" and len(args) > 1 and args[1] in ("$http_host", "${http_host}"):
            add(path, line, "MEDIUM", "host_spoofing", "proxy_set_header Host $http_host forwards the client's raw Host "
                                                      "header; use $host (validated against server_name)")
        if name in ("add_header", "proxy_set_header", "more_set_headers") or (
                name == "return" and a0 in ("301", "302", "303", "307", "308")):
            value = " ".join(args[1:]) if name != "more_set_headers" else " ".join(args)
            if any(v in value for v in SPLITTING_VARS):
                add(path, line, "MEDIUM", "header_splitting", f"{name} uses $uri/$document_uri, which are URL-decoded and can "
                                                              "carry a CR/LF into the response headers; use $request_uri")
            if name == "add_header" and "\n" in value:
                add(path, line, "LOW", "multiline_header", "add_header value spans several lines; most clients reject or "
                                                           "mis-parse folded header values")
        if name == "if" and len(args) >= 3 and args[0].strip("(") in ("$http_origin", "$http_referer") and \
                args[1] in ("~", "~*"):
            rx = args[2].rstrip(")")
            if not rx.startswith("^") or not rx.endswith("$") or re.search(r"(?<!\\)\.", rx.replace(".*", "")):
                add(path, line, "MEDIUM", "origin_regex", f"{args[0].strip('(')} regex '{rx}' is not anchored (^...$) or has "
                                                           "unescaped dots, so look-alike origins/referers can match")


def _contexts(nodes, parent_headers, server, out, depth=0):
    """Walk server/location blocks applying add_header inheritance (a level with any add_header
    of its own inherits none from above)."""
    for n in nodes:
        if n["block"] is None:
            continue
        if n["name"] == "server" and depth >= 0:
            own = headers_at(n["block"])
            eff = own if own else parent_headers
            out.append(("server", n, eff, n))
            _contexts(n["block"], eff, n, out, depth + 1)
        elif n["name"] in ("location", "if", "limit_except") and server is not None:
            own = headers_at(n["block"])
            eff = own if own else parent_headers
            out.append((n["name"], n, eff, server, parent_headers, own))
            _contexts(n["block"], eff, server, out, depth + 1)
        elif n["name"] in ("http",):
            own = headers_at(n["block"])
            _contexts(n["block"], own or parent_headers, server, out, depth)


def server_label(server):
    names = [a for n in server["block"] if n["name"] == "server_name" for a in n["args"]]
    listen = [n["args"][0] for n in server["block"] if n["name"] == "listen" and n["args"]]
    return (names[0] if names and names[0] not in ("_", '""') else "default") + (" (%s)" % listen[0] if listen else "")


def check_headers(tree, add, root_file):
    found = []
    _contexts(tree, headers_at(tree), None, found)
    servers = [c for c in found if c[0] == "server"]
    sec = [h.lower() for h in SECURITY_HEADERS]
    if not servers:
        present = {n["args"][0].lower() for n in walk(tree) if n["name"] == "add_header" and n["args"]}
        for header in SECURITY_HEADERS:
            if header.lower() not in present:
                add(root_file, None, "MEDIUM", "missing_header", f"no add_header for {header} found (no server blocks here "
                                                                 "to check inheritance against)")
        return
    for _, node, eff, _ in servers:
        is_ssl = any(n["name"] == "listen" and "ssl" in n["args"] for n in node["block"]) or any(
            n["name"] == "ssl" and n["args"][:1] == ["on"] for n in node["block"])
        for header in SECURITY_HEADERS:
            if header == "Strict-Transport-Security" and not is_ssl:
                continue
            if header.lower() not in eff:
                add(node["file"], node["line"], "MEDIUM", "missing_header",
                    f"server {server_label(node)}: no add_header for {header} (effective at server level, including "
                    "headers inherited from http)")
            elif "always" not in eff[header.lower()]["args"][2:]:
                h = eff[header.lower()]
                add(h["file"], h["line"], "LOW", "header_not_always",
                    f"add_header {header} without 'always' is not sent on error responses (4xx/5xx)")
    for c in found:
        if c[0] == "server":
            continue
        kind, node, eff, server, parent, own = c
        if not own:
            continue
        dropped = [h for h in SECURITY_HEADERS if h.lower() in parent and h.lower() not in own]
        if dropped:
            where = " ".join([kind] + node["args"])
            add(node["file"], node["line"], "MEDIUM", "add_header_redefinition",
                f"{where} in server {server_label(server)} sets its own add_header, so nginx drops the inherited "
                f"{', '.join(dropped)} for these responses")


def check_alias(tree, add):
    for n in walk(tree):
        if n["name"] != "location" or not n["block"] or not n["args"]:
            continue
        if n["args"][0] in ("~", "~*", "=", "@") or n["args"][0].startswith("@"):
            continue
        prefix = n["args"][-1]
        for d in n["block"]:
            if d["name"] == "alias" and d["args"] and not prefix.endswith("/") and d["args"][0].endswith("/"):
                add(d["file"], d["line"], "HIGH", "alias_traversal",
                    f"location {prefix} (no trailing slash) with alias {d['args'][0]} (trailing slash): requests for "
                    f"{prefix}../ map outside the aliased directory -- end both with '/' or neither")


def audit_tree(tree, root_file, files_read):
    findings = []

    def add(path, line, sev, rule, msg):
        findings.append(_f(path, line, sev, rule, msg))

    check_directives(tree, add)
    check_headers(tree, add, root_file)
    check_alias(tree, add)
    names = {n["name"] for n in walk(tree)}
    if "ssl_protocols" not in names:
        add(root_file, None, "INFO", "ssl_protocols_unset", "no explicit ssl_protocols directive found (nginx defaults apply)")
    if "server_tokens" not in names:
        add(root_file, None, "LOW", "server_tokens_default",
            "server_tokens not set -- nginx defaults to 'on' (version disclosure)")
    if "ssl_certificate" in names and "ssl_dhparam" not in names:
        add(root_file, None, "LOW", "no_dhparam", "ssl_certificate present but no ssl_dhparam directive -- relying on "
                                                  "nginx/OpenSSL default DH params")
    return findings


# --------------------------------------------------------------------------- inputs

def find_files(path):
    if os.path.isfile(path):
        return [path]
    files = []
    for root, _dirs, names in os.walk(path):
        for n in names:
            if n.endswith(".conf") or n == "nginx.conf":
                files.append(os.path.join(root, n))
    return sorted(files)


def scan_paths(path):
    """Returns (files_read, findings). A file -> one tree with includes followed. A directory with an
    nginx.conf -> that tree (plus a note for .conf files it never includes). Otherwise each *.conf alone."""
    findings = []
    if os.path.isfile(path):
        roots = [path]
    else:
        main = os.path.join(path, "nginx.conf")
        roots = [main] if os.path.isfile(main) else find_files(path)
    if not roots:
        return [], None
    read = []
    for root in roots:
        source = Source()
        tree = load(root, source, os.path.dirname(os.path.abspath(root)), findings)
        read += [p for p in source.read if p not in read]
        findings += audit_tree(tree, root, source.read)
    if os.path.isdir(path) and os.path.isfile(os.path.join(path, "nginx.conf")):
        for f in find_files(path):
            if os.path.abspath(f) not in {os.path.abspath(r) for r in read}:
                findings.append(_f(f, None, "INFO", "not_included", "not included from nginx.conf, so not active "
                                                                     "(not audited)"))
    return read, findings


def scan_dump(text, label=None):
    files, root = parse_dump(text)
    findings = []
    source = Source(files)
    tree = load(root, source, os.path.dirname(root), findings)
    findings += audit_tree(tree, root, source.read)
    if label:
        for f in findings:
            f["file"] = f"{label}:{f['file']}"
    return [f"{label}:{p}" if label else p for p in source.read], findings


def docker_dump(container):
    """`nginx -T` inside the container; None if that isn't possible (no shell/nginx binary)."""
    try:
        p = subprocess.run(["docker", "exec", container, "nginx", "-T"], stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, universal_newlines=True, timeout=60)
    except (FileNotFoundError, subprocess.TimeoutExpired) as e:
        raise RuntimeError(f"docker failed: {e}")
    if p.returncode == 0 and "# configuration file" in p.stdout:
        return p.stdout
    if "No such container" in p.stderr or "is not running" in p.stderr:
        raise RuntimeError(f"docker failed: {p.stderr.strip()}")
    return None


def docker_extract(container):
    tmpdir = tempfile.mkdtemp(prefix="nginx-audit-")
    try:
        subprocess.run(["docker", "cp", f"{container}:/etc/nginx", tmpdir + "/nginx"], check=True,
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
    except (subprocess.CalledProcessError, FileNotFoundError) as e:
        shutil.rmtree(tmpdir, ignore_errors=True)
        raise RuntimeError(f"docker cp failed: {getattr(e, 'stderr', None) or e}")
    return tmpdir


ERRANT_CLI_INFO = {  # read by ci/gen_tools_table.py and ci/conformance.py (docs/CLI-STANDARD.md)
    "network": False,
    "unreachable_exit": None,
    "fail_on_aliases": {},
    "legacy_flags": [],
    "no_fail_on": None,
}

EXAMPLES = """\
Examples:
  $ nginx-config-auditor /etc/nginx/nginx.conf
  $ sudo nginx-config-auditor --local --min-severity medium
  $ nginx -T | nginx-config-auditor --dump -
  $ nginx-config-auditor /etc/nginx/ --fail-on medium

Failing:
  --fail-on high (the default) exits 1 when a HIGH finding exists, medium when
  a MEDIUM or HIGH one does, low for LOW and above, never always exits 0 for
  findings. INFO findings never fail. --min-severity only filters the output,
  the exit code looks at every finding.

Exit codes:
  0  no finding at or above --fail-on
  1  at least one finding at or above --fail-on
  2  usage or input error: nothing to scan, parse error, or `nginx -T` or
     docker failed (legacy code, kept for existing scripts)
  3  unexpected error
"""


def build_parser():
    ap = ErrantParser(
        prog="nginx-config-auditor", help_on_empty=True,
        description="Audit nginx configuration for insecure settings, on the merged include tree.",
        epilog=EXAMPLES)
    ap.add_argument("--version", action="version", version="%(prog)s " + __version__)
    tgt = ap.add_argument_group("Target")
    tgt.add_argument("path", nargs="?", help="config file or directory to scan")
    tgt.add_argument("--docker", metavar="CONTAINER", help="audit the config of this running container (nginx -T, "
                                                          "or docker cp of /etc/nginx)")
    tgt.add_argument("--local", action="store_true", help="run `nginx -T` on this host and audit the merged config")
    tgt.add_argument("--dump", metavar="FILE", help="audit saved `nginx -T` output ('-' for stdin)")
    out = ap.add_argument_group("Output")
    out.add_argument("--json", action="store_true", help="output findings as JSON instead of text")
    out.add_argument("-q", "--quiet", action="store_true", help="print nothing on stdout (exit code only)")
    out.add_argument("--min-severity", default="INFO", type=str.upper, choices=list(SEVERITY_ORDER),
                     help="only show findings at or above this severity, in any case (default INFO)")
    fail = ap.add_argument_group("Failing")
    errant_add_fail_on(fail, "high", what="a finding")
    return ap


# BEGIN errant_cli
# Shared command-line block of the Errant Solutions free tools (stdlib only; tested on Python 3.7 to 3.14).
# Source of truth: errant-solutions-web/ci/errant_cli.py. It is vendored between the BEGIN/END markers
# into every single-file tool by ci/sync-errant-cli.py: do not edit the copy in a tool, edit the source
# and run the sync. Standard: errant-solutions-web/docs/CLI-STANDARD.md.
import argparse as _ec_argparse
import difflib as _ec_difflib
import os as _ec_os
import re as _ec_re
import shutil as _ec_shutil
import sys as _ec_sys
import textwrap as _ec_textwrap

ERRANT_CLI_VERSION = 1
ERRANT_HELP_COLUMNS = 80
ERRANT_FAIL_ON = ("high", "medium", "low", "never")


def errant_error(prog, what, todo):
    """The one error style: `<command>: error: <what> (<what to do>)` on stderr. Returns the line."""
    line = "%s: error: %s (%s)" % (prog, what, todo)
    print(line, file=_ec_sys.stderr)
    return line


def errant_selftest():
    """Call first thing in main(): ERRANT_SELFTEST_CRASH=1 forces an unexpected error, so exit code 3 is testable."""
    if _ec_os.environ.get("ERRANT_SELFTEST_CRASH"):
        raise RuntimeError("forced by ERRANT_SELFTEST_CRASH")


def errant_unexpected(prog, exc):
    """The one line for an unexpected error (no traceback); returns the exit code 3."""
    errant_error(prog, "unexpected %s: %s" % (type(exc).__name__, exc),
                 "this is a bug in %s, please report it at https://errant.solutions/contact.html" % prog)
    return 3


def errant_legacy_exit(code, reason):
    """One stderr line for an exit code kept for existing scripts, e.g. `exit 2 (legacy: unreachable target)`."""
    print("exit %d (legacy: %s)" % (code, reason), file=_ec_sys.stderr)


def errant_positive_seconds(text):
    try:
        value = float(text)
    except ValueError:
        value = 0.0
    if not value > 0 or value != value or value == float("inf"):
        raise _ec_argparse.ArgumentTypeError("must be a number of seconds above 0, e.g. 10")
    return value


def errant_add_timeout(parser, default=10.0, what="each network request"):
    """`--timeout SECONDS` for every tool that talks to the network."""
    return parser.add_argument("--timeout", type=errant_positive_seconds, default=default, metavar="SECONDS",
                               help="give up on %s after SECONDS (default %g)" % (what, default))


def errant_add_fail_on(parser, default, aliases=None, what="a finding", extra=""):
    """The one `--fail-on` flag: high|medium|low|never. `aliases` maps a legacy value onto one of them
    (accepted, documented in --help, same exit code as before). Read it with errant_fail_on(args.fail_on, aliases)."""
    aliases = dict(aliases or {})
    note = ""
    if aliases:
        note = " Also accepted: %s." % ", ".join("%s (= %s)" % (k, v) for k, v in sorted(aliases.items()))
    return parser.add_argument(
        "--fail-on", choices=list(ERRANT_FAIL_ON) + sorted(aliases), default=default,
        metavar="{%s}" % ",".join(ERRANT_FAIL_ON),
        help="exit 1 when %s is at or above this severity; never = always exit 0 for findings "
             "(default %s).%s%s" % (what, default, note, (" " + extra) if extra else ""))


def errant_fail_on(value, aliases=None):
    """Map an accepted alias onto high|medium|low|never."""
    return (aliases or {}).get(value, value)


def errant_severity_reaches(severity, fail_on):
    """True when `severity` (high|medium|low, any case) is at or above the canonical `fail_on` threshold."""
    if fail_on == "never":
        return False
    order = {"low": 1, "medium": 2, "high": 3}
    return order.get(str(severity).lower(), 0) >= order[fail_on]


class ErrantFormatter(_ec_argparse.RawDescriptionHelpFormatter):
    """Help at most 80 columns wide, whatever the terminal says; description and epilog are wrapped per
    paragraph (a paragraph with an indented line, such as `Examples:` or `Exit codes:` blocks, is kept as written); a long {a,b,c} choice list is
    shown as the option's name in the usage and spelled out in its help text."""

    def __init__(self, prog, indent_increment=2, max_help_position=24, width=None):
        if width is None:
            width = min(_ec_shutil.get_terminal_size().columns, ERRANT_HELP_COLUMNS) - 2
        super().__init__(prog, indent_increment, max_help_position, width)

    def _fill_text(self, text, width, indent):
        out = []
        for para in _ec_re.split(r"\n\s*\n", text.strip("\n")):
            lines = para.split("\n")
            if lines[0][:1] in (" ", "\t", "$") or any(ln[:1] in (" ", "\t") for ln in lines[1:]):
                out.append("\n".join(indent + ln if ln.strip() else ln for ln in lines))
            else:
                out.append(_ec_textwrap.fill(" ".join(p.strip() for p in lines), max(width, 20), initial_indent=indent,
                                             subsequent_indent=indent, break_long_words=False, break_on_hyphens=False))
        return "\n\n".join(out)

    @staticmethod
    def _long_choices(action):
        return (action.metavar is None and action.choices is not None
                and len(",".join(str(c) for c in action.choices)) > 24)

    def _metavar_formatter(self, action, default_metavar):
        if self._long_choices(action):
            name = action.dest.upper() if action.option_strings else action.dest
            return lambda tuple_size: (name,) * tuple_size
        return super()._metavar_formatter(action, default_metavar)

    def _get_help_string(self, action):
        text = action.help or ""
        if self._long_choices(action):
            text += " (one of: %s)" % ", ".join(str(c) for c in action.choices)
        return text


class ErrantParser(_ec_argparse.ArgumentParser):
    """argparse with the Errant standard behaviour: no abbreviations, did-you-mean for flags and choices,
    help on stderr and exit 2 when nothing (or a required argument) is given, errors in the one style
    `<command>: error: <what> (<what to do>)`, exit code 2 for every usage error."""

    def __init__(self, *args, **kwargs):
        # no allow_abbrev=False: before Python 3.8 it also refuses `-n5` and `-vq`; _ec_check_flags rejects abbreviations itself
        kwargs.setdefault("formatter_class", ErrantFormatter)
        self._ec_help_on_empty = kwargs.pop("help_on_empty", True)
        super().__init__(*args, **kwargs)

    # -- helpers -------------------------------------------------------------------------------------------
    def _ec_flags(self):
        return sorted(f for a in self._actions if a.help != _ec_argparse.SUPPRESS for f in a.option_strings if f.startswith("--"))

    def _ec_known(self):
        return {f for a in self._actions for f in a.option_strings}

    def _ec_hint(self):
        return "run `%s --help`" % self.prog

    def fail(self, what, todo=None):
        """Usage error from tool code: `<command>: error: <what> (<todo>)`, exit 2."""
        errant_error(self.prog, what, todo or self._ec_hint())
        _ec_sys.exit(2)

    def _ec_check_flags(self, args):
        """Unknown flags are reported first (before a missing required argument hides them)."""
        known = self._ec_known()
        for tok in args:
            if tok == "--":
                return
            if not tok.startswith("-") or tok == "-" or _ec_re.match(r"^-\d", tok):
                continue
            name = tok.split("=", 1)[0] if tok.startswith("--") else tok[:2]
            if name in known:
                continue
            near = [f for f in self._ec_flags() if name.startswith("--") and f.startswith(name)][:3]  # an abbreviation
            near = near or _ec_difflib.get_close_matches(name, self._ec_flags(), n=2, cutoff=0.6)
            todo = ("did you mean %s? run `%s --help` for all options" % (" or ".join(near), self.prog)
                    if near else self._ec_hint() + " for the options")
            self.fail("unknown option %s" % name, todo)

    # -- argparse hooks ------------------------------------------------------------------------------------
    def parse_known_args(self, args=None, namespace=None):
        argv = list(_ec_sys.argv[1:] if args is None else args)
        if not argv and self._ec_help_on_empty and self.prefix_chars:
            self.print_help(_ec_sys.stderr)
            _ec_sys.exit(2)
        self._ec_check_flags(argv)
        return super().parse_known_args(argv, namespace)

    def error(self, message):
        m = _ec_re.match(r"the following arguments are required: (.*)$", message)
        if m:
            self.print_help(_ec_sys.stderr)
            print(file=_ec_sys.stderr)
            self.fail("missing required argument: %s" % m.group(1), "see the usage above")
        m = _ec_re.match(r"unrecognized arguments: (.*)$", message)
        if m:
            self.fail("unexpected argument %s" % m.group(1).split()[0], self._ec_hint())
        m = _ec_re.match(r"argument (.+?): invalid choice: '?(.*?)'? \(choose from (.*)\)$", message)
        if m:
            names, bad, shown = m.groups()
            choices = [c.strip().strip("'") for c in shown.split(", ")]
            near = _ec_difflib.get_close_matches(bad, choices, n=2, cutoff=0.5)
            near = near or [c for c in choices if c.lower() == bad.lower()]
            lead = "did you mean %s? " % " or ".join("'%s'" % n for n in near) if near else ""
            self.fail("invalid value '%s' for %s" % (bad, names.split("/")[0]),
                      "%schoose from %s" % (lead, ", ".join(choices)))
        m = _ec_re.match(r"argument (.+?): expected (one argument|at least one argument|\d+ arguments?)$", message)
        if m:
            self.fail("%s needs a value" % m.group(1).split("/")[0], "for example `%s %s VALUE`; %s"
                      % (self.prog, m.group(1).split("/")[0], self._ec_hint()))
        m = _ec_re.match(r"argument (.+?): invalid (int|float|\w+) value: '?(.*?)'?$", message)
        if m:
            kind = {"int": "a whole number", "float": "a number"}.get(m.group(2), "a " + m.group(2))
            self.fail("invalid value '%s' for %s" % (m.group(3), m.group(1).split("/")[0]), "expected " + kind)
        m = _ec_re.match(r"argument (.+?): (.*)$", message)
        if m:
            self.fail("%s: %s" % (m.group(1).split("/")[0], m.group(2)), self._ec_hint())
        self.fail(message, self._ec_hint())
# END errant_cli


def main(argv=None):
    try:
        errant_selftest()
        return _main(argv)
    except Exception as e:  # never let a traceback look like exit code 1 (findings)
        return errant_unexpected("nginx-config-auditor", e)


def _main(argv=None):
    ap = build_parser()
    args = ap.parse_args(argv)

    if sum(bool(x) for x in (args.path, args.docker, args.local, args.dump)) != 1:
        ap.fail("give exactly one of: a path, --docker, --local or --dump", "run `nginx-config-auditor --help`")
    try:
        if args.docker:
            text = docker_dump(args.docker)
            if text is not None:
                files, findings = scan_dump(text, args.docker)
            else:
                tmp = docker_extract(args.docker)
                try:
                    files, findings = scan_paths(os.path.join(tmp, "nginx"))
                finally:
                    shutil.rmtree(tmp, ignore_errors=True)
                findings = findings or []
                prefix = os.path.join(tmp, "nginx")
                for f in findings:
                    f["file"] = f"{args.docker}:/etc/nginx" + f["file"][len(prefix):]
                files = [f"{args.docker}:/etc/nginx" + p[len(prefix):] for p in files]
        elif args.local or args.dump:
            if args.local:
                try:
                    p = subprocess.run(["nginx", "-T"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                       universal_newlines=True)
                except FileNotFoundError:
                    raise RuntimeError("`nginx` not found on PATH (try /usr/sbin, or run as root)")
                if p.returncode != 0:
                    raise RuntimeError(f"`nginx -T` failed: {p.stderr.strip()}")
                text = p.stdout
            else:
                if args.dump == "-":
                    text = sys.stdin.read()
                else:
                    with open(args.dump, errors="replace") as fh:
                        text = fh.read()
            files, findings = scan_dump(text)
        else:
            if not os.path.exists(args.path):
                ap.fail(f"path not found: {args.path}", "check the path")
            files, findings = scan_paths(args.path)
            if files == [] and findings is None:
                ap.fail(f"no .conf files found under {args.path}", "point it at nginx.conf or a directory with .conf files")
    except (RuntimeError, OSError) as e:
        errant_error(ap.prog, str(e), "check the target and that nginx or docker works; see --help")
        return 2
    except ParseError as e:
        errant_error(ap.prog, f"parse error: {e}", "fix the config syntax, `nginx -t` shows the same problem")
        return 2
    return report(args, files, findings)


def report(args, files, all_findings):
    min_sev = SEVERITY_ORDER[args.min_severity]
    shown = [f for f in all_findings if SEVERITY_ORDER[f["severity"]] <= min_sev]
    shown.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["file"], f["line"] or 0))

    fail_on = errant_fail_on(args.fail_on)
    code = 1 if any(errant_severity_reaches(f["severity"], fail_on) for f in all_findings) else 0

    if args.quiet:
        pass
    elif args.json:
        print(json.dumps({"schema_version": 1, "tool": "nginx-config-auditor", "version": __version__,
                          "exit_code": code, "results": shown}, indent=2))
    else:
        print(f"nginx-config-auditor: scanned {len(files)} file(s), {len(shown)} finding(s)\n")
        for f in shown:
            loc = f"{f['file']}:{f['line']}" if f["line"] else f["file"]
            print(f"[{f['severity']:6}] {f['rule']:24} {loc}\n         {f['message']}\n")
    return code


if __name__ == "__main__":
    sys.exit(main())
