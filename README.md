# Project Sentinel

A lightweight, server-optimized firewall and network filter with a web UI, inspired by PFsense and AdGuard Home.

## Local policy editor

Run `python3 policy.py` (Python 3.10+) from a private checkout and open
`http://127.0.0.1:8080`. The editor accepts one rule per line. Add, edit,
or remove lines and save to replace the local `sentinel.rules` file.

```text
tcp 192.0.2.0/24 443
udp 2001:db8::/64 5353
domain ads.example.org
```

The first two examples generate inbound drop rules for a source network
and destination port. The third marks a domain and its subdomains as local
to dnsmasq, preventing forwarding to upstream resolvers. Local records
can still resolve. Run `bash update_blocklists.sh` before starting the editor
to import community hosts lists. Review those sources before using them.

The preview and downloads are generated when the editor starts or saves.
Download `sentinel.nft` and `sentinel.conf` for independent review.
This editor never loads rules into the kernel, opens a DNS listener or
runs privileged commands. Treat the files as standalone configurations,
not as updates to existing rules. In particular, reloading an nftables
table without reconciling its existing rules can duplicate entries.

Use the editor on a trusted single-user machine. Other local users can
also reach the loopback port. Do not expose it through a reverse proxy.
Run `python3 -m unittest test_policy` for validation and loopback tests.

## Legacy C dashboard

The original static dashboard uses the same default port. Stop the editor
first or select another editor port with `--port`.

### 1. Build and Run the Web UI Server
```sh
gcc -o sentinel_server sentinel_server.c
./sentinel_server
```

Then open http://localhost:8080 in your browser.

### 2. Manage Firewall
```sh
chmod +x sentinel_fw.sh
./sentinel_fw.sh start   # Start firewall
./sentinel_fw.sh status  # Show firewall status
./sentinel_fw.sh stop    # Stop firewall
```
