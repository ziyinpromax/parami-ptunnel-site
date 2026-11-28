# P Tunnel Website

Static website for P Tunnel — the iPhone path. All client-side: keys stay in the
browser's localStorage, never sent to any server.

- **Key List** — paste vless/vmess/trojan/ss/socks/ssh/wireguard/hysteria1/hysteria2
  + nm- locked links (decoded on import), rename/delete, tap to view.
- **Lock / Unlock** — NetMod nm- lock (AES-128-ECB + PKCS#7 + base64, key[0]),
  same routine as the Android app's LockEncoder / Decoder.java. zivpn:// unlock
  too (AES-256-CBC). darktunnel is NOT decoded on the web yet — Android app only.
  Lock is obfuscation, not real security.
- **File export/download** — Lock File (.txt) / Plain File (.txt), import .txt.
- **Sub Link** — fetch plain-list + base64 subs, dedup, Refresh, Delete; paste
  fallback when the sub host blocks browser fetch (CORS).
- **Share Link** — per key, `…/#key=<url-encoded key>`; opening it auto-imports
  the key into the visitor's Key List. The fragment never leaves the browser.
- **iPhone Export** — copy key link / share link, WireGuard .conf download,
  step-by-step import into free iOS clients (Streisand / V2Box / WireGuard).
- **Contact** — Telegram @paramiteam1 + Parami Group logo.

## Honest limits (shown on the site too)

- The website **cannot Connect VPN itself** — browsers cannot route device
  traffic. Connect happens in the iOS client app (Streisand/V2Box/WireGuard)
  or the Android P Tunnel app.
- iPhone cannot install an APK (Android-only) — Link is the path for iPhone.

## Deploy

Free GitHub Pages: `python3 deploy.py` (creates/updates repo
`parami-ptunnel-site`, enables Pages, verifies the live URL).
Live: https://ziyinpromax.github.io/parami-ptunnel-site/

## Tests

`node tests/test.js` — 69 checks (FIPS-197 AES vectors, nm roundtrip all 8
schemes × keys 0/1/2, zivpn vs Node crypto, sub parser, share link).
`node tests/dom-smoke.js` — boots app.js on a fake DOM, share-link auto-import.
Java cross-check: JS-generated nm- links decode in Decoder.java (25/25).
