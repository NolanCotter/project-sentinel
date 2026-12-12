"""Loopback-only policy editor. No privileged operations or command execution."""
import argparse
import html
from http.server import BaseHTTPRequestHandler, HTTPServer
import ipaddress
from pathlib import Path
import re
import secrets
import tempfile
from urllib.parse import parse_qs

LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def domain(value):
    name = value.lower().removesuffix(".")
    if (len(name) > 253 or "." not in name or name.endswith(".localhost")
            or not all(LABEL.fullmatch(part) for part in name.split("."))):
        raise ValueError("Enter a complete ASCII domain name")
    return name


def blocked_domains(directory):
    names = set()
    for source in directory.glob("*.hosts"):
        with source.open(encoding="utf-8", errors="replace") as entries:
            for line in entries:
                fields = line.partition("#")[0].split()
                if fields and fields[0] in {"0.0.0.0", "127.0.0.1", "::"}:
                    for host in fields[1:]:
                        try:
                            names.add(domain(host))
                        except ValueError:
                            continue
    return names


def normalize(line):
    parts = line.split()
    if len(parts) == 2 and parts[0] == "domain":
        return "domain " + domain(parts[1])
    if len(parts) == 3 and parts[0] in {"tcp", "udp"}:
        network = ipaddress.ip_network(parts[1])
        port = int(parts[2])
        if network.prefixlen and "%" not in parts[1] and 1 <= port <= 65535:
            return f"{parts[0]} {network} {port}"
    raise ValueError("Expected domain NAME or tcp/udp NETWORK PORT")


def render(text, imported):
    rules = sorted({normalize(line) for line in text.splitlines() if line.strip()})
    names = set(imported)
    nft = ["table inet sentinel {", "  chain input {",
           "    type filter hook input priority 0; policy accept;"]
    for line in rules:
        kind, value, *port = line.split()
        if kind == "domain":
            names.add(value)
        else:
            family = "ip6" if ":" in value else "ip"
            nft.append(f"    {family} saddr {value} {kind} dport {port[0]} counter drop")
    nft.extend(["  }", "}"])
    dns = "".join(f"local=/{name}/\n" for name in sorted(names))
    return "\n".join(rules), "\n".join(nft) + "\n", dns


class Editor(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.connection.settimeout(5)

    def reply(self, body, mime="text/plain", status=200):
        data = body.encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Content-Security-Policy", "default-src 'none'; form-action 'self'; frame-ancestors 'none'")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.headers.get("Host") != self.server.authority:
            return self.send_error(403)
        text, nft, dns = self.server.policy
        if self.path == "/sentinel.nft":
            return self.reply(nft)
        if self.path == "/sentinel.conf":
            return self.reply(dns)
        if self.path != "/":
            return self.send_error(404)
        self.reply(f"""<!doctype html><title>Sentinel</title><main>
<h1>Sentinel policy</h1><p>Edit one rule per line. Saving updates the files you can download here.
No live firewall or DNS settings change.</p>
<pre>tcp 192.0.2.0/24 443
udp 2001:db8::/64 5353
domain ads.example.org</pre>
<form method="post"><input type="hidden" name="token" value="{self.server.token}">
<textarea name="rules" rows="15" cols="68">{html.escape(text)}</textarea>
<p><button>Validate and save</button></p></form>
<h2>Firewall preview</h2><pre>{html.escape(nft)}</pre>
<a href="/sentinel.nft">nftables policy</a> ·
<a href="/sentinel.conf">dnsmasq local domains ({dns.count(chr(10))})</a></main>""", "text/html")

    def do_POST(self):
        if (self.path != "/" or self.headers.get("Host") != self.server.authority
                or self.headers.get("Origin") != "http://" + self.server.authority):
            return self.send_error(403)
        try:
            size = int(self.headers.get("Content-Length", "-1"))
            if not 0 <= size <= 65536:
                return self.send_error(413)
            form = parse_qs(self.rfile.read(size).decode(), keep_blank_values=True, max_num_fields=2)
            if form.get("token") != [self.server.token] or "rules" not in form:
                return self.send_error(403)
            policy = render(form["rules"][0], self.server.imported)
        except ValueError:
            return self.reply("Invalid rule. Check domain, network and port.", status=400)
        path = self.server.file
        with tempfile.NamedTemporaryFile("w", dir=path.parent, delete=False) as tmp:
            tmp.write(policy[0])
        Path(tmp.name).replace(path)
        self.server.policy = policy
        self.send_response(303)
        self.send_header("Location", "/")
        self.end_headers()


def serve(directory, port):
    path = directory / "sentinel.rules"
    imported = blocked_domains(directory / "blocklists")
    policy = render(path.read_text() if path.exists() else "", imported)
    server = HTTPServer(("127.0.0.1", port), Editor)
    server.file, server.imported, server.policy = path, imported, policy
    server.token = secrets.token_hex(32)
    server.authority = f"127.0.0.1:{server.server_port}"
    return server


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8080)
    with serve(Path.cwd(), parser.parse_args().port) as httpd:
        print("Open http://" + httpd.authority)
        httpd.serve_forever()
