# MR DNS Tunnel — Setup & Test Guide

This adds a new, independent protocol ("MR DNS Tunnel") to the DNS VPN app, alongside the
existing legacy DNS-forward mode. It does not touch or replace that mode.

Wire format reference: see the header comment in `mr_dns_server.py` and
`MrDnsProtocol.kt` — both files describe the exact same byte layout and must be kept in sync
if you ever change one of them.

## 1. Domain NS delegation (do this first — propagation can take time)

You need a domain (or subdomain) you control, e.g. `tun.example.com`, delegated to your VPS so
it becomes the **authoritative DNS server** for that zone. At your domain's DNS provider:

1. Create an `A` record: `ns1.tun.example.com` → `<your VPS public IP>`
2. Create an `NS` record: `tun.example.com` → `ns1.tun.example.com`

(If `tun.example.com` is itself a subdomain of a zone you manage at the same provider, this is
usually just two records as above. If it's a brand-new domain, do the same at the registrar's
DNS panel.)

Verify propagation before moving on:
```bash
dig NS tun.example.com +short
# should eventually show ns1.tun.example.com.
```

## 2. Install the server on the VPS

Copy `mr_dns_server.py` and `install-mr-dns.sh` to the VPS (same directory), then:
```bash
chmod +x install-mr-dns.sh
sudo ./install-mr-dns.sh --domain tun.example.com
```
- Omit `--secret` to have one generated for you (printed at the end, also saved to
  `/opt/mr-dns/secret.txt`, root-only).
- The script only installs its own Python venv, its own systemd service (`mr-dns`), and three
  narrowly-scoped iptables rules (NAT for the tunnel's own subnet + forwarding for its own TUN
  interface). It never modifies your existing SSH, Xray, V2Ray/VMess/Trojan, or other services,
  and re-running it is safe (every step checks-then-adds instead of blindly appending).

Check it came up:
```bash
systemctl status mr-dns
journalctl -u mr-dns -f
```

## 3. Configure the Android app

Open the app → protocol picker → **MR DNS Tunnel**, then fill in:

| Field | Value |
|---|---|
| Config Name | anything, e.g. `My VPS` |
| DNS Tunnel Domain | `tun.example.com` |
| VPS Server IP | your VPS public IP |
| DNS Server Port | `53` |
| Authentication Password / Secret | the secret printed by the install script |
| Connection Mode | `udp_tcp` (recommended — falls back to TCP/53 if UDP is blocked) |
| MTU | `1200` (safe default) |
| Query Timeout | `4000` |
| Retry Count | `3` |

Tap **Save Config**.

## 4. Test, in this order (don't skip to Connect)

1. **Test DNS** — confirms *something* answers on `<VPS IP>:53`. If this fails, check:
   - the VPS firewall / security group actually allows UDP+TCP 53 inbound from anywhere
   - `systemctl status mr-dns` is active
2. **Test Tunnel** — runs the real HELLO handshake (secret check + key derivation) without
   attaching to the VPN. Open **View Log** to see the exact stage reached and, on failure, which
   of these it was:
   - DNS resolution failure (nothing answers at all)
   - Domain delegation failure (something answers, but not authoritative for your domain — check
     step 1 again, and re-check with `dig`)
   - Authentication failure (secret mismatch between the app and `/opt/mr-dns/secret.txt`)
   - Tunnel negotiation failure (handshake reply malformed)
3. **Connect** — only after 1 and 2 both succeed. Then, from the phone, with the VPN connected:
   ```
   (in a browser or curl app) check "what is my ip" — it must show the VPS's public IP,
   not the phone's carrier/Wi-Fi IP.
   ```
   On the VPS, confirm packets are actually flowing:
   ```bash
   sudo tcpdump -ni mrdns0 -c 20        # should show IP traffic while the phone browses
   sudo iptables -t nat -L POSTROUTING -v -n   # packet/byte counters should increase
   ```

If step 4.3's "what is my IP" check does **not** show the VPS IP, the tunnel is not actually
routing traffic yet — a working DNS handshake (steps 1–2) is necessary but not sufficient; don't
consider it a success until you've verified this specific step.

## 5. Known limitations (stated plainly, not hidden)

- This has been written to match the Android client's wire format exactly and reviewed line by
  line, but it has **not been run end-to-end against a real phone + live VPS** in the environment
  that produced it (no device, no real VPS, no network egress available there). Budget real
  on-device + on-VPS debugging time, and lean on **View Log**'s specific failure reasons.
- Throughput will be modest — every fragment is a full DNS round trip, so this is suitable as a
  fallback/censorship-circumvention transport, not a replacement for your SSH/Xray modes on a
  normal network.
- Only one actively connected phone session is fully handled end-to-end (downstream TUN packets
  are routed back to the single matching/most-recent session). If you need two phones tunneling
  at once, the server needs a small extension to allocate a distinct TUN IP per session — flag it
  and it can be added.
- No automatic idle-session cleanup yet (sessions live until the service restarts). Fine for
  personal use; add a reaper if you expose this more broadly.
