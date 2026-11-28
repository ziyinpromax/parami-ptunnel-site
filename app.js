/* P Tunnel Website — pure logic (Node-testable) + browser UI.
   All work is client-side: keys stay in this browser's localStorage,
   never sent to any server. URL fragments (#key=...) never leave the browser.
   NetMod lock is obfuscation, not real security — anyone with a decoder can open it. */
(function (root) {
'use strict';

/* ================= AES (pure JS, S-box generated from GF(2^8) math) ================= */
function gmul(a, b) {
  var p = 0;
  for (var i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    var hi = a & 0x80;
    a = (a << 1) & 0xff;
    if (hi) a ^= 0x1b;
    b >>= 1;
  }
  return p;
}
function ginv(a) {
  if (a === 0) return 0;
  var r = 1;
  for (var i = 0; i < 254; i++) r = gmul(r, a);
  return r;
}
function rotl8(x, n) { return ((x << n) | (x >> (8 - n))) & 0xff; }
var SBOX = new Array(256), INV_SBOX = new Array(256);
(function () {
  for (var i = 0; i < 256; i++) {
    var x = ginv(i);
    var s = x ^ rotl8(x, 1) ^ rotl8(x, 2) ^ rotl8(x, 3) ^ rotl8(x, 4) ^ 0x63;
    SBOX[i] = s; INV_SBOX[s] = i;
  }
})();
var RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36, 0x6c, 0xd8, 0xab, 0x4d];

function keyExpand(key) {
  var Nk = key.length / 4, Nr = Nk + 6, w = [];
  for (var i = 0; i < Nk; i++) w.push([key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]]);
  for (i = Nk; i < 4 * (Nr + 1); i++) {
    var t = w[i - 1].slice();
    if (i % Nk === 0) {
      t = [SBOX[t[1]] ^ RCON[i / Nk - 1], SBOX[t[2]], SBOX[t[3]], SBOX[t[0]]];
    } else if (Nk > 6 && i % Nk === 4) {
      t = [SBOX[t[0]], SBOX[t[1]], SBOX[t[2]], SBOX[t[3]]];
    }
    w.push([w[i - Nk][0] ^ t[0], w[i - Nk][1] ^ t[1], w[i - Nk][2] ^ t[2], w[i - Nk][3] ^ t[3]]);
  }
  return { w: w, Nr: Nr };
}
function addRoundKey(s, w, round) {
  for (var c = 0; c < 4; c++) for (var r = 0; r < 4; r++) s[r + 4 * c] ^= w[round * 4 + c][r];
}
function subBytes(s, inv) {
  for (var i = 0; i < 16; i++) s[i] = inv ? INV_SBOX[s[i]] : SBOX[s[i]];
}
function shiftRows(s, inv) {
  var t = s.slice();
  for (var r = 0; r < 4; r++) for (var c = 0; c < 4; c++) {
    var src = inv ? (c - r + 4) % 4 : (c + r) % 4;
    s[r + 4 * c] = t[r + 4 * src];
  }
}
function mixColumns(s, inv) {
  for (var c = 0; c < 4; c++) {
    var a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
    if (!inv) {
      s[4 * c] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3;
      s[4 * c + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3;
      s[4 * c + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3);
      s[4 * c + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2);
    } else {
      s[4 * c] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9);
      s[4 * c + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13);
      s[4 * c + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11);
      s[4 * c + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14);
    }
  }
}
function aesBlock(key, block, decrypt) {
  var e = keyExpand(key), s = block.slice();
  if (!decrypt) {
    addRoundKey(s, e.w, 0);
    for (var r = 1; r < e.Nr; r++) { subBytes(s, false); shiftRows(s, false); mixColumns(s, false); addRoundKey(s, e.w, r); }
    subBytes(s, false); shiftRows(s, false); addRoundKey(s, e.w, e.Nr);
  } else {
    addRoundKey(s, e.w, e.Nr);
    for (r = e.Nr - 1; r >= 1; r--) { shiftRows(s, true); subBytes(s, true); addRoundKey(s, e.w, r); mixColumns(s, true); }
    shiftRows(s, true); subBytes(s, true); addRoundKey(s, e.w, 0);
  }
  return s;
}
function aesEcb(key, data, decrypt) {
  var out = [];
  for (var i = 0; i < data.length; i += 16) out = out.concat(aesBlock(key, data.slice(i, i + 16), decrypt));
  return out;
}
function aesCbcDecrypt(key, iv, data) {
  var out = [], prev = iv.slice();
  for (var i = 0; i < data.length; i += 16) {
    var block = data.slice(i, i + 16);
    var dec = aesBlock(key, block, true);
    for (var j = 0; j < 16; j++) dec[j] ^= prev[j];
    out = out.concat(dec);
    prev = block;
  }
  return out;
}
function pkcs7Pad(data) {
  var pad = 16 - (data.length % 16), out = data.slice();
  for (var i = 0; i < pad; i++) out.push(pad);
  return out;
}
function pkcs7Unpad(data) {
  if (!data.length) return null;
  var n = data[data.length - 1];
  if (n < 1 || n > 16 || n > data.length) return null;
  for (var i = 0; i < n; i++) if (data[data.length - 1 - i] !== n) return null;
  return data.slice(0, data.length - n);
}

/* ================= base64 / utf8 ================= */
function b64encode(bytes) {
  var bin = '';
  for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin);
}
function b64decode(s) {
  var clean = String(s || '').replace(/\s+/g, '');
  if (!clean) throw new Error('empty');
  var bin = atob(clean);
  var out = [];
  for (var i = 0; i < bin.length; i++) out.push(bin.charCodeAt(i));
  return out;
}
function b64decodeUrl(s) {
  return b64decode(String(s || '').replace(/-/g, '+').replace(/_/g, '/'));
}
function utf8Encode(str) {
  var out = [], i, c;
  for (i = 0; i < str.length; i++) {
    c = str.charCodeAt(i);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) { out.push(0xc0 | (c >> 6), 0x80 | (c & 0x3f)); }
    else if (c >= 0xd800 && c < 0xdc00 && i + 1 < str.length) {
      var c2 = str.charCodeAt(++i);
      var cp = 0x10000 + ((c - 0xd800) << 10) + (c2 - 0xdc00);
      out.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    } else out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 0x3f), 0x80 | (c & 0x3f));
  }
  return out;
}
function utf8Decode(bytes) {
  var s = '';
  for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
  return decodeURIComponent(escape(s));
}
function isPrintableText(str) {
  for (var i = 0; i < str.length; i++) {
    var ch = str.charCodeAt(i);
    if ((ch < 0x20 && ch !== 10 && ch !== 13 && ch !== 9) || ch === 0x7f) return false;
  }
  return true;
}

/* ================= NetMod lock (mirror of Decoder.java) ================= */
/* Obfuscated key table — same bytes as Keys.java; XOR 0x18 at runtime. */
var NM_OBF = [
  [0x24, 0x76, 0x2b, 0x6c, 0x2d, 0x61, 0x76, 0x2c, 0x46, 0x76, 0x2b, 0x6c, 0x75, 0x28, 0x7c, 0x26],
  [0x47, 0x76, 0x7d, 0x6c, 0x6b, 0x61, 0x76, 0x79, 0x47, 0x76, 0x7d, 0x6c, 0x75, 0x77, 0x7c, 0x47],
  [0x76, 0x71, 0x7b, 0x7d, 0x6c, 0x6a, 0x61, 0x7a, 0x6d, 0x7c, 0x7c, 0x61, 0x7f, 0x77, 0x77, 0x76]
];
function nmKey(k) {
  var out = [];
  for (var i = 0; i < 16; i++) out.push(NM_OBF[k][i] ^ 0x18);
  return out;
}
var NM_SCHEMES = ['nm-ssh', 'nm-vless', 'nm-vmess', 'nm-ss', 'nm-trojan', 'nm-trojan-go',
  'nm-ssr', 'nm-socks', 'nm-dns', 'nm-http', 'nm-hysteria2', 'nm-wireguard', 'nm-xray-json'];
function nmDecode(input) {
  var s = String(input || '').trim();
  var sep = s.indexOf('://');
  if (sep < 0) return { error: 'nm- link မဟုတ်ပါ' };
  var scheme = s.substring(0, sep);
  if (NM_SCHEMES.indexOf(scheme) < 0) return { error: 'nm- link မဟုတ်ပါ' };
  var body = s.substring(sep + 3).replace(/\s+/g, '');
  if (!body) return { error: 'link အလွတ်ဖြစ်နေပါတယ်' };
  var ct;
  try { ct = b64decode(body); } catch (e) { return { error: 'base64 မမှန်ပါ' }; }
  if (!ct.length || ct.length % 16 !== 0) return { error: 'key ဖွင့်မရပါ (ပုံစံမမှန်ပါ)' };
  for (var k = 0; k < 3; k++) {
    try {
      var pt = pkcs7Unpad(aesEcb(nmKey(k), ct, true));
      if (!pt) continue;
      var text = utf8Decode(pt);
      if (!isPrintableText(text)) continue;
      var plain = text;
      if (scheme === 'nm-vless') plain = 'vless://' + text;
      else if (scheme === 'nm-socks') plain = 'socks://' + text;
      return { ok: true, plain: plain, scheme: scheme, keyIndex: k };
    } catch (e) { /* try next key */ }
  }
  return { error: 'nm- ဖွင့်မရပါ — key မမှန်တာ (သို့) link ပျက်နေတာဖြစ်နိုင်ပါတယ်' };
}
/* Lockable schemes — exactly the Android LockEncoder.LOCKABLE list. */
var PLAIN_TO_NM = {
  vless: 'nm-vless', vmess: 'nm-vmess', trojan: 'nm-trojan', ss: 'nm-ss',
  socks: 'nm-socks', ssh: 'nm-ssh', wireguard: 'nm-wireguard',
  hysteria2: 'nm-hysteria2', http: 'nm-http'
};
function normaliseScheme(scheme) {
  if (scheme === 'hy2') return 'hysteria2';
  if (scheme === 'wg') return 'wireguard';
  if (scheme === 'socks5') return 'socks';
  return scheme;
}
function nmEncode(plainLink, keyIndex) {
  var s = String(plainLink || '').trim();
  var m = s.match(/^([a-z0-9_-]+):\/\/(.*)$/i);
  if (!m) return { error: 'link ပုံစံမမှန်ပါ — scheme://... ပုံစံ ဖြစ်ရပါမယ်' };
  var scheme = normaliseScheme(m[1].toLowerCase());
  var nmScheme = PLAIN_TO_NM[scheme];
  if (!nmScheme) return { error: '“' + scheme + '” အတွက် nm- lock ပုံစံ မရှိပါ' };
  var k = (keyIndex === 1 || keyIndex === 2) ? keyIndex : 0;
  /* Mirror LockEncoder.encode exactly: full plain text as-is, EXCEPT
     vless / socks which encrypt only the body after scheme://. */
  var body = s;
  if (scheme === 'vless') body = s.substring('vless://'.length);
  else if (scheme === 'socks') body = m[2];
  var data = pkcs7Pad(utf8Encode(body));
  var ct = aesEcb(nmKey(k), data, false);
  return { ok: true, lock: nmScheme + '://' + b64encode(ct), scheme: nmScheme, keyIndex: k };
}

/* ================= ZiVPN decode (AES-256-CBC, key = SHA-256 of fixed password) ================= */
/* Derived key stored obfuscated (XOR 0x18), exactly as computed from the fixed password;
   IV is 16 zero bytes (same as ZivpnKeys/ZivpnDecoder). */
var ZIVPN_KEY_OBF = [0x2c, 0xbc, 0x3c, 0xc1, 0xb5, 0x7c, 0x4f, 0x6e, 0x73, 0x5a, 0x27, 0x12, 0x38, 0x99, 0x06, 0xde, 0x82, 0x65, 0xdd, 0x1a, 0xd7, 0x24, 0x77, 0x0c, 0x96, 0x13, 0x64, 0x71, 0xe2, 0x68, 0x8c, 0xef];
function zivpnDecode(input) {
  var s = String(input || '').trim();
  if (s.indexOf('zivpn://') !== 0) return { error: 'zivpn:// link မဟုတ်ပါ' };
  var body = s.substring('zivpn://'.length).replace(/\s+/g, '');
  if (!body) return { error: 'link အလွတ်ဖြစ်နေပါတယ်' };
  var ct;
  try { ct = b64decode(body); } catch (e) { return { error: 'base64 မမှန်ပါ' }; }
  if (!ct.length || ct.length % 16 !== 0) return { error: 'key ဖွင့်မရပါ (ပုံစံမမှန်ပါ)' };
  try {
    var key = [];
    for (var i = 0; i < 32; i++) key.push(ZIVPN_KEY_OBF[i] ^ 0x18);
    var pt = pkcs7Unpad(aesCbcDecrypt(key, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], ct));
    if (!pt) return { error: 'zivpn ဖွင့်မရပါ' };
    var text = utf8Decode(pt);
    if (!isPrintableText(text)) return { error: 'zivpn ဖွင့်မရပါ — XML မဟုတ်ပါ' };
    return { ok: true, plain: text, scheme: 'zivpn' };
  } catch (e) { return { error: 'zivpn ဖွင့်မရပါ' }; }
}

/* ================= link parsing (display only) ================= */
function parseLink(raw) {
  var s = String(raw || '').trim();
  var out = { raw: s, type: 'key', name: '', host: '', port: 0 };
  if (!s) return out;
  var m = s.match(/^([a-z0-9_-]+):\/\/(.*)$/i);
  if (!m) {
    if (s.indexOf('[Interface]') >= 0) {
      out.type = 'wireguard';
      var hn = s.match(/^\s*#\s*(.+)$/m);
      out.name = hn ? hn[1].trim() : 'WireGuard';
      var ep = s.match(/Endpoint\s*=\s*([^:\s]+):(\d+)/i);
      if (ep) { out.host = ep[1]; out.port = parseInt(ep[2], 10); }
      return out;
    }
    return out;
  }
  var scheme = m[1].toLowerCase(), rest = m[2];
  out.type = scheme;
  if (scheme === 'vmess') {
    try {
      var j = JSON.parse(utf8Decode(b64decode(rest.split('#')[0].split('?')[0])));
      out.host = j.add || ''; out.port = parseInt(j.port || '0', 10) || 0;
      out.name = j.ps || out.host;
    } catch (e) { out.name = 'VMess'; }
    return out;
  }
  var hash = rest.indexOf('#');
  if (hash >= 0) { try { out.name = decodeURIComponent(rest.substring(hash + 1)); } catch (e) { out.name = rest.substring(hash + 1); } rest = rest.substring(0, hash); }
  var q = rest.indexOf('?');
  if (q >= 0) rest = rest.substring(0, q);
  var at = rest.lastIndexOf('@');
  var hostport = at >= 0 ? rest.substring(at + 1) : rest;
  var hm = hostport.match(/^\[([^\]]+)\]:(\d+)$/) || hostport.match(/^([^:\/]+):(\d+)$/);
  if (hm) { out.host = hm[1]; out.port = parseInt(hm[2], 10); }
  else out.host = hostport;
  if (scheme === 'ss') {
    try {
      var dec = utf8Decode(b64decode(rest));
      var dm = dec.match(/@([^:]+):(\d+)/);
      if (dm) { out.host = dm[1]; out.port = parseInt(dm[2], 10); }
    } catch (e) { /* keep as-is */ }
  }
  if (!out.name) out.name = out.host || scheme;
  return out;
}
function detectKind(text) {
  var s = String(text || '').trim();
  if (!s) return null;
  if (s.indexOf('nm-') === 0 || s.indexOf('zivpn://') === 0 || s.indexOf('darktunnel://') === 0) return 'locked';
  if (s.indexOf('[Interface]') >= 0) return 'wireguard-conf';
  if (/^[a-z0-9_-]+:\/\//i.test(s)) return 'link';
  return null;
}
/* Decode one pasted/imported item to a plain link (or an error). */
function decodeItem(text) {
  var s = String(text || '').trim();
  if (s.indexOf('nm-') === 0) {
    var r = nmDecode(s);
    if (!r.ok) return { error: r.error };
    return { plain: r.plain, locked: s, isLocked: true };
  }
  if (s.indexOf('zivpn://') === 0) {
    var z = zivpnDecode(s);
    if (!z.ok) return { error: z.error };
    return { plain: z.plain, locked: s, isLocked: true, note: 'zivpn XML — ဖွင့်ပြီးသား config' };
  }
  if (s.indexOf('darktunnel://') === 0) {
    return { error: 'darktunnel link ကို website မှာ ဖြေမရသေးပါ — Android P Tunnel app မှာ ဖြေလို့ရပါတယ်' };
  }
  if (/^[a-z0-9_-]+:\/\//i.test(s) || s.indexOf('[Interface]') >= 0) return { plain: s, locked: '', isLocked: false };
  return { error: 'key ပုံစံ မသိပါ — link (သို့) nm- lock link paste လုပ်ပါ' };
}

/* ================= subscription parsing ================= */
function parseSubText(body) {
  var text = String(body || '');
  var lines = [];
  var trimmed = text.trim();
  if (trimmed) {
    try {
      var dec = utf8Decode(b64decode(trimmed.replace(/\s+/g, '')));
      if (dec.indexOf('://') >= 0) text = dec;
    } catch (e) { /* not base64 — keep as plain text */ }
  }
  text.split(/\r?\n/).forEach(function (ln) {
    var t = ln.trim();
    if (!t || t.charAt(0) === '#') return;
    lines.push(t);
  });
  return lines;
}
function parseSubLines(lines) {
  var added = [], skipped = 0;
  lines.forEach(function (ln) {
    var d = decodeItem(ln);
    if (d.error) { skipped++; return; }
    added.push(d);
  });
  return { items: added, skipped: skipped };
}

/* ================= WireGuard .conf builder (iPhone export) ================= */
function wgConfFromLink(link) {
  var p = parseLink(link);
  var m = String(link).match(/^wireguard:\/\/([^?#]+)/i);
  if (!m) return null;
  var conf = '[Interface]\nPrivateKey = ' + decodeURIComponent(m[1]) + '\nAddress = 10.0.0.2/32\nDNS = 1.1.1.1\n\n[Peer]\nPublicKey = \nEndpoint = ' + (p.host || '') + ':' + (p.port || 51820) + '\nAllowedIPs = 0.0.0.0/0, ::/0\n';
  return conf;
}

/* ================= share link (fragment only — never sent to server) ================= */
function makeShareLink(baseUrl, plainLink) {
  return baseUrl + '#key=' + encodeURIComponent(plainLink);
}
function readShareFragment(hash) {
  var h = String(hash || '');
  if (h.charAt(0) === '#') h = h.substring(1);
  if (h.indexOf('key=') !== 0) return null;
  try { return decodeURIComponent(h.substring(4)); } catch (e) { return null; }
}

/* Export pure functions for Node tests. */
if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    aesBlock: aesBlock, aesEcb: aesEcb, aesCbcDecrypt: aesCbcDecrypt,
    pkcs7Pad: pkcs7Pad, pkcs7Unpad: pkcs7Unpad,
    b64encode: b64encode, b64decode: b64decode, utf8Encode: utf8Encode, utf8Decode: utf8Decode,
    nmDecode: nmDecode, nmEncode: nmEncode, zivpnDecode: zivpnDecode,
    parseLink: parseLink, decodeItem: decodeItem, parseSubText: parseSubText, parseSubLines: parseSubLines,
    wgConfFromLink: wgConfFromLink, makeShareLink: makeShareLink, readShareFragment: readShareFragment
  };
}

/* ================= browser UI ================= */
if (typeof document !== 'undefined') {
  var $ = function (id) { return document.getElementById(id); };
  function esc(s) {
    return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }
  function uid() { return 'k' + Date.now().toString(36) + Math.floor(Math.random() * 1e6).toString(36); }
  function loadJSON(k, d) { try { return JSON.parse(localStorage.getItem(k) || '') || d; } catch (e) { return d; } }
  function saveJSON(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch (e) { /* storage full/blocked */ } }
  var keys = loadJSON('ptunnel.keys', []);
  var subs = loadJSON('ptunnel.subs', []);
  var toastTimer = null;
  function toast(msg) {
    var t = $('toast');
    t.textContent = msg; t.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.classList.remove('show'); }, 2600);
  }
  function copyText(text, okMsg) {
    function fallback() {
      var ta = document.createElement('textarea');
      ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); toast(okMsg || '📋 Copy ပြီးပါပြီ'); }
      catch (e) { toast('Copy မရပါ — စာကို ကိုယ်တိုင် ရွေးပြီး copy လုပ်ပါ'); }
      document.body.removeChild(ta);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { toast(okMsg || '📋 Copy ပြီးပါပြီ'); }, fallback);
    } else fallback();
  }
  function downloadFile(name, text) {
    try {
      var blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = name;
      document.body.appendChild(a); a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 500);
      toast('💾 Download စပါပြီ — ' + name);
    } catch (e) {
      toast('Download မရပါ — စာကို copy လုပ်ပြီး သိမ်းပါ');
    }
  }
  function fileNameFor(k, kind) {
    var base = (k.name || k.host || 'key').replace(/[^A-Za-z0-9_-]+/g, '-').replace(/^-+|-+$/g, '') || 'key';
    var d = new Date();
    var ds = d.getFullYear() + String(d.getMonth() + 1).padStart(2, '0') + String(d.getDate()).padStart(2, '0');
    return base + '-' + kind + '-' + ds + '.txt';
  }
  function siteBaseUrl() {
    return location.origin + location.pathname;
  }

  /* ---------- key store ---------- */
  function addDecoded(d, subId) {
    if (keys.some(function (k) { return k.plain === d.plain; })) return null;
    var p = parseLink(d.plain);
    var k = {
      id: uid(), name: p.name || 'Server', type: p.type || 'key',
      host: p.host || '', port: p.port || 0,
      plain: d.plain, locked: d.locked || '', isLocked: !!d.isLocked,
      subId: subId || '', created: Date.now()
    };
    keys.unshift(k);
    saveJSON('ptunnel.keys', keys);
    return k;
  }
  function importText(text, subId) {
    var added = 0, skipped = 0;
    String(text || '').split(/\r?\n/).forEach(function (ln) {
      var t = ln.trim();
      if (!t || t.charAt(0) === '#') return;
      var d = decodeItem(t);
      if (d.error) { skipped++; return; }
      if (addDecoded(d, subId)) added++;
    });
    renderKeys();
    return { added: added, skipped: skipped };
  }

  /* ---------- render keys ---------- */
  var openMenuId = null;
  function renderKeys() {
    var list = $('keyList');
    $('keyCount').textContent = keys.length ? '(' + keys.length + ' ခု)' : '';
    $('keyEmpty').style.display = keys.length ? 'none' : 'block';
    var html = '';
    keys.forEach(function (k) {
      html += '<div class="keyrow" data-id="' + esc(k.id) + '">'
        + '<div class="top"><span class="nm">' + esc(k.name) + '</span>'
        + '<span class="badge">' + esc(String(k.type).toUpperCase()) + '</span>'
        + '<span class="badge ' + (k.isLocked ? 'lock' : 'plain') + '">' + (k.isLocked ? '🔒 Locked' : 'Plain') + '</span></div>'
        + '<div class="sub">' + esc(k.host ? k.host + (k.port ? ':' + k.port : '') : k.plain.slice(0, 40)) + '</div>'
        + '<div class="acts">'
        + '<button class="btn small" data-act="detail">👁 ကြည့်မယ်</button>'
        + '<button class="btn small" data-act="menu">⋯</button>'
        + '</div></div>';
    });
    list.innerHTML = html;
    list.querySelectorAll('.keyrow').forEach(function (row) {
      var id = row.getAttribute('data-id');
      row.querySelector('[data-act="detail"]').addEventListener('click', function () { showDetail(id); });
      row.querySelector('[data-act="menu"]').addEventListener('click', function () { openRowMenu(id); });
    });
  }
  function findKey(id) { for (var i = 0; i < keys.length; i++) if (keys[i].id === id) return keys[i]; return null; }
  function showDetail(id) {
    var k = findKey(id);
    if (!k) return;
    openMenuId = id;
    $('detailTitle').textContent = k.name;
    $('detailBody').innerHTML =
      '<p><b>Protocol:</b> ' + esc(k.type) + ' · <b>Server:</b> ' + esc(k.host + (k.port ? ':' + k.port : '')) + '</p>'
      + '<p class="muted">Plain link</p><pre class="code">' + esc(k.plain) + '</pre>'
      + (k.locked ? '<p class="muted">Lock link</p><pre class="code">' + esc(k.locked) + '</pre>' : '')
      + '<p class="warn">⚠️ ဒီ website က VPN Connect လုပ်မပေးပါ — browser က ဖုန်းတစ်ခုလုံးရဲ့ အင်တာနက်ကို လမ်းကြောင်းပြောင်းလို့မရလို့ပါ။ Connect က iPhone app (Streisand / V2Box) ထဲမှာပဲ လုပ်ပါ။</p>';
    $('detailSheet').classList.add('open');
    $('backdrop').classList.add('open');
  }
  function openRowMenu(id) {
    var k = findKey(id);
    if (!k) return;
    openMenuId = id;
    var acts = [
      ['share', '🔗 Link ပေးမယ် (Share Link)'],
      [k.isLocked ? 'unlock' : 'lock', k.isLocked ? '🔓 Unlock (Lock ဖြုတ်မယ်)' : '🔒 Lock (Lock key လုပ်မယ်)'],
      ['copyLock', '📋 Copy Lock Link'],
      ['copyPlain', '📋 Copy Plain Link'],
      ['exportLock', '💾 Lock File ထုတ်မယ်'],
      ['exportPlain', '💾 Plain File ထုတ်မယ်'],
      ['iphone', '🍎 iPhone အတွက် Export'],
      ['rename', '✏️ Rename'],
      ['delete', '🗑 Delete']
    ];
    $('menuTitle').textContent = k.name;
    var body = $('menuBody');
    body.innerHTML = '';
    acts.forEach(function (a) {
      var b = document.createElement('button');
      b.className = 'btn ghost';
      b.textContent = a[1];
      b.addEventListener('click', function () { closeSheets(); rowAction(a[0], id); });
      body.appendChild(b);
    });
    $('rowMenu').classList.add('open');
    $('backdrop').classList.add('open');
  }
  function closeSheets() {
    $('rowMenu').classList.remove('open');
    $('detailSheet').classList.remove('open');
    $('backdrop').classList.remove('open');
    openMenuId = null;
  }
  function lockOf(k) {
    if (k.locked) return { ok: true, lock: k.locked };
    var r = nmEncode(k.plain, 0);
    if (!r.ok) return { error: r.error };
    k.locked = r.lock; k.isLocked = true;
    saveJSON('ptunnel.keys', keys);
    return { ok: true, lock: r.lock };
  }
  function unlockOf(k) {
    if (!k.isLocked) return { ok: true, plain: k.plain };
    var d = decodeItem(k.locked || k.plain);
    if (d.error) return { error: d.error };
    k.plain = d.plain; k.isLocked = false;
    saveJSON('ptunnel.keys', keys);
    return { ok: true, plain: d.plain };
  }
  function rowAction(act, id) {
    var k = findKey(id);
    if (!k) return;
    if (act === 'share') {
      copyText(makeShareLink(siteBaseUrl(), k.plain), '🔗 Link copy ပြီးပါပြီ — ပို့လိုက်လို့ရပြီ');
    } else if (act === 'lock') {
      var l = lockOf(k);
      if (l.error) { toast('Lock မရပါ — ' + l.error); return; }
      toast('🔒 Lock လုပ်ပြီးပါပြီ'); renderKeys();
    } else if (act === 'unlock') {
      var u = unlockOf(k);
      if (u.error) { toast('Unlock မရပါ — ' + u.error); return; }
      toast('🔓 Unlock လုပ်ပြီးပါပြီ'); renderKeys();
    } else if (act === 'copyLock') {
      var lk = lockOf(k);
      if (lk.error) { toast('Copy မရပါ — ' + lk.error); return; }
      copyText(lk.lock);
    } else if (act === 'copyPlain') {
      copyText(k.plain);
    } else if (act === 'exportLock') {
      var el = lockOf(k);
      if (el.error) { toast('Export မရပါ — ' + el.error); return; }
      downloadFile(fileNameFor(k, 'lock'), el.lock + '\n');
    } else if (act === 'exportPlain') {
      downloadFile(fileNameFor(k, 'plain'), k.plain + '\n');
    } else if (act === 'iphone') {
      showTab('iphone');
      $('iphoneKey').innerHTML = '<b>' + esc(k.name) + '</b> (' + esc(k.type) + ') — အောက်က အဆင့်အတိုင်း လုပ်ပါ';
      $('iphoneLink').value = k.plain;
      $('iphoneShare').value = makeShareLink(siteBaseUrl(), k.plain);
      var wg = wgConfFromLink(k.plain);
      $('iphoneWg').style.display = wg ? 'inline-block' : 'none';
      if (wg) $('iphoneWg').onclick = function () { downloadFile(fileNameFor(k, 'wireguard') .replace('.txt', '.conf'), wg); };
    } else if (act === 'rename') {
      var nm = prompt('နာမည် အသစ်', k.name);
      if (nm && nm.trim()) { k.name = nm.trim(); saveJSON('ptunnel.keys', keys); renderKeys(); }
    } else if (act === 'delete') {
      if (confirm('"' + k.name + '" ကို ဖျက်မလား?')) {
        keys = keys.filter(function (x) { return x.id !== id; });
        saveJSON('ptunnel.keys', keys); renderKeys();
      }
    }
  }

  /* ---------- tabs ---------- */
  function showTab(name) {
    document.querySelectorAll('.tab').forEach(function (t) { t.classList.toggle('sel', t.id === 'tab-' + name); });
    document.querySelectorAll('nav button').forEach(function (b) { b.classList.toggle('sel', b.getAttribute('data-tab') === name); });
    if (name === 'subs') renderSubs();
  }

  /* ---------- lock maker ---------- */
  function doMakeLock() {
    var plain = $('lockPlain').value.trim();
    if (!plain) { $('lockMsg').textContent = 'အရင် သာမန် key paste လုပ်ပါ'; return; }
    var r = nmEncode(plain, 0);
    if (!r.ok) { $('lockMsg').textContent = '✗ ' + r.error; $('lockOut').textContent = 'Lock လုပ်မရပါ'; return; }
    $('lockOut').textContent = r.lock;
    $('lockMsg').textContent = '✓ Lock key ရပါပြီ (' + r.scheme + ' · key[0])';
  }
  function doDecodeLock() {
    var t = $('unlockText').value.trim();
    if (!t) { $('unlockMsg').textContent = 'အရင် lock link paste လုပ်ပါ'; return; }
    var r;
    if (t.indexOf('nm-') === 0) r = nmDecode(t);
    else if (t.indexOf('zivpn://') === 0) r = zivpnDecode(t);
    else if (t.indexOf('darktunnel://') === 0) r = { error: 'darktunnel link ကို website မှာ ဖြေမရသေးပါ — Android P Tunnel app မှာ ဖြေလို့ရပါတယ်' };
    else r = { error: 'nm- / zivpn:// link မဟုတ်ပါ' };
    if (r.error) { $('unlockMsg').textContent = '✗ ' + r.error; $('unlockOut').textContent = 'ဖွင့်မရပါ'; return; }
    $('unlockOut').textContent = r.plain;
    $('unlockMsg').textContent = '✓ ဖွင့်ပြီးပါပြီ (' + (r.scheme || '') + (r.keyIndex != null ? ' · key[' + r.keyIndex + ']' : '') + ')';
  }

  /* ---------- subs ---------- */
  function renderSubs() {
    var list = $('subList');
    if (!subs.length) { list.innerHTML = '<div class="empty">Sub မရှိသေးပါ</div>'; return; }
    var html = '';
    subs.forEach(function (s) {
      html += '<div class="subrow"><div class="nm">' + esc(s.name || s.host || 'Sub') + '</div>'
        + '<div class="sub">🌐 ' + esc(s.host || '') + '<br>🔑 ' + (s.keyCount || 0) + ' keys · 🕐 ' + (s.lastUpdated ? new Date(s.lastUpdated).toLocaleString() : '—') + '</div>'
        + '<div style="margin-top:8px"><button class="btn small" data-act="refresh" data-id="' + esc(s.id) + '">🔄 Refresh</button> '
        + '<button class="btn small danger" data-act="delete" data-id="' + esc(s.id) + '">🗑 Delete</button></div></div>';
    });
    list.innerHTML = html;
    list.querySelectorAll('button').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var id = btn.getAttribute('data-id'), act = btn.getAttribute('data-act');
        if (act === 'refresh') fetchSub(id);
        else deleteSub(id);
      });
    });
  }
  function fetchSubText(url) {
    return fetch(url, { method: 'GET', redirect: 'follow' }).then(function (resp) {
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      return resp.text();
    });
  }
  function applySubText(sub, text) {
    var lines = parseSubText(text);
    var res = parseSubLines(lines);
    var added = 0;
    res.items.forEach(function (d) { if (addDecoded(d, sub.id)) added++; });
    sub.keyCount = keys.filter(function (k) { return k.subId === sub.id; }).length;
    sub.lastUpdated = Date.now();
    saveJSON('ptunnel.subs', subs);
    renderSubs(); renderKeys();
    return { added: added, skipped: res.skipped };
  }
  function fetchSub(id) {
    var sub = null;
    subs.forEach(function (s) { if (s.id === id) sub = s; });
    if (!sub) return;
    $('subMsg').textContent = 'ဆွဲနေတယ်…';
    fetchSubText(sub.url).then(function (text) {
      var r = applySubText(sub, text);
      $('subMsg').textContent = '✓ Refresh ပြီးပါပြီ — အသစ် ' + r.added + ' ခု · ကျော် ' + r.skipped + ' လိုင်း';
    }).catch(function (e) {
      $('subMsg').textContent = '✗ ဆွဲမရပါ — ' + e.message + '။ Sub host က browser ကနေ ဆွဲတာကို ပိတ်ထားရင် (CORS) အောက်က box ထဲမှာ Sub အကြောင်းအရာကို paste လုပ်ပြီး သွင်းလို့ရပါတယ်။';
    });
  }
  function addSub() {
    var name = $('subName').value.trim();
    var url = $('subUrl').value.trim();
    if (!url) { $('subMsg').textContent = 'URL အရင် ထည့်ပါ'; return; }
    var host = '';
    try { host = new URL(url).host; } catch (e) { host = url; }
    var sub = { id: uid(), name: name || host, url: url, host: host, keyCount: 0, lastUpdated: 0 };
    subs.unshift(sub);
    saveJSON('ptunnel.subs', subs);
    $('subName').value = ''; $('subUrl').value = '';
    fetchSub(sub.id);
  }
  function deleteSub(id) {
    var keepKeys = !confirm('Sub ကို ဖျက်မလား?\nOK = Sub နဲ့အတူ သူ့ရဲ့ key တွေပါ ဖျက်မယ်\nCancel = Sub ပဲ ဖျက်မယ်၊ key တွေ ထားမယ်');
    subs = subs.filter(function (s) { return s.id !== id; });
    if (!keepKeys) keys = keys.filter(function (k) { return k.subId !== id; });
    saveJSON('ptunnel.subs', subs); saveJSON('ptunnel.keys', keys);
    renderSubs(); renderKeys();
  }

  /* ---------- share link on load ---------- */
  function handleShareLink() {
    var shared = readShareFragment(location.hash);
    if (!shared) return;
    try { history.replaceState(null, '', location.pathname + location.search); } catch (e) { /* ignore */ }
    var r = importText(shared, '');
    if (r.added > 0) toast('🔗 Link ကနေ key ' + r.added + ' ခု ရပါပြီ — Key List မှာ ကြည့်လို့ရပြီ');
    else if (r.skipped > 0) toast('Link ထဲက key ဖတ်မရပါ — link ပျက်နေတာဖြစ်နိုင်ပါတယ်');
    else toast('ဒီ key ရှိပြီးသားပါ');
  }

  /* ---------- bind ---------- */
  function bind() {
    document.querySelectorAll('nav button').forEach(function (b) {
      b.addEventListener('click', function () { showTab(b.getAttribute('data-tab')); });
    });
    $('pasteBtn').addEventListener('click', function () {
      if (navigator.clipboard && navigator.clipboard.readText) {
        navigator.clipboard.readText().then(function (t) { if (t) $('addText').value = t; else toast('Clipboard ဗလာဖြစ်နေပါတယ်'); }, function () { toast('Clipboard ဖတ်ခွင့် မရပါ — ကိုယ်တိုင် paste လုပ်ပါ'); });
      } else toast('ဒီ browser မှာ clipboard ဖတ်မရပါ — ကိုယ်တိုင် paste လုပ်ပါ');
    });
    $('addSaveBtn').addEventListener('click', function () {
      var t = $('addText').value.trim();
      if (!t) { $('addMsg').textContent = 'Key အရင် paste လုပ်ပါ'; return; }
      var r = importText(t, '');
      $('addMsg').textContent = r.added > 0 ? '✓ ' + r.added + ' ခု ထည့်ပြီးပါပြီ' + (r.skipped ? ' (' + r.skipped + ' လိုင်း ကျော်သွားပါတယ်)' : '') : '✗ ' + 'ထည့်မရပါ — key ပုံစံ စစ်ပါ';
      if (r.added > 0) { $('addText').value = ''; showTab('keys'); }
    });
    $('pickFileBtn').addEventListener('click', function () { $('fileInput').click(); });
    $('fileInput').addEventListener('change', function (ev) {
      var f = ev.target.files && ev.target.files[0];
      if (!f) return;
      var rd = new FileReader();
      rd.onload = function () {
        var r = importText(String(rd.result || ''), '');
        $('addMsg').textContent = r.added > 0 ? '✓ File ကနေ ' + r.added + ' ခု ထည့်ပြီးပါပြီ' : '✗ File ထဲက key ဖတ်မရပါ';
        if (r.added > 0) showTab('keys');
      };
      rd.readAsText(f);
      ev.target.value = '';
    });
    $('makeLockBtn').addEventListener('click', doMakeLock);
    $('lockCopyBtn').addEventListener('click', function () {
      var t = $('lockOut').textContent;
      if (t && t.indexOf('nm-') === 0) copyText(t); else toast('အရင် Lock Key ထုတ်ပါ');
    });
    $('lockExportBtn').addEventListener('click', function () {
      var t = $('lockOut').textContent;
      if (!t || t.indexOf('nm-') !== 0) { toast('အရင် Lock Key ထုတ်ပါ'); return; }
      downloadFile('lock-key-' + Date.now() + '.txt', t + '\n');
    });
    $('unlockBtn').addEventListener('click', doDecodeLock);
    $('unlockCopyBtn').addEventListener('click', function () {
      var t = $('unlockOut').textContent;
      if (t && t.indexOf('://') > 0) copyText(t); else toast('အရင် Plain ပြပါ');
    });
    $('unlockSaveBtn').addEventListener('click', function () {
      var t = $('unlockOut').textContent;
      if (!t || t.indexOf('://') < 0) { toast('အရင် Plain ပြပါ'); return; }
      var r = importText(t, '');
      $('unlockMsg').textContent = r.added > 0 ? '✓ Key List ထဲ သိမ်းပြီးပါပြီ' : '✗ ' + 'သိမ်းမရပါ (ရှိပြီးသားဖြစ်နိုင်ပါတယ်)';
      if (r.added > 0) renderKeys();
    });
    $('subAddBtn').addEventListener('click', addSub);
    $('subPasteBtn').addEventListener('click', function () {
      var t = $('subPasteText').value.trim();
      if (!t) { $('subMsg').textContent = 'Sub အကြောင်းအရာ အရင် paste လုပ်ပါ'; return; }
      var r = parseSubLines(parseSubText(t));
      var added = 0;
      r.items.forEach(function (d) { if (addDecoded(d, '')) added++; });
      $('subMsg').textContent = '✓ Paste ကနေ ' + added + ' ခု ထည့်ပြီးပါပြီ · ကျော် ' + r.skipped + ' လိုင်း';
      $('subPasteText').value = '';
      renderKeys();
    });
    $('copySiteBtn').addEventListener('click', function () { copyText(siteBaseUrl(), '🔗 Website Link copy ပြီးပါပြီ'); });
    $('iphoneCopyLink').addEventListener('click', function () {
      var t = $('iphoneLink').value.trim();
      if (t) copyText(t); else toast('အရင် Key List က key တစ်ခုရဲ့ ⋯ → iPhone Export နှိပ်ပါ');
    });
    $('iphoneCopyShare').addEventListener('click', function () {
      var t = $('iphoneShare').value.trim();
      if (t) copyText(t, '🔗 Share Link copy ပြီးပါပြီ'); else toast('အရင် Key List က key တစ်ခုရဲ့ ⋯ → iPhone Export နှိပ်ပါ');
    });
    $('menuCloseBtn').addEventListener('click', closeSheets);
    $('detailCloseBtn').addEventListener('click', closeSheets);
    $('backdrop').addEventListener('click', closeSheets);
    renderKeys();
    renderSubs();
    handleShareLink();
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
  else bind();
}

})(typeof self !== 'undefined' ? self : this);
