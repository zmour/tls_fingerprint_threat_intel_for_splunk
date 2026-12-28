"""Intel store (KV tlsfp_intel), feed parsing, field detection, JA4 decoding and matching."""
import csv
import io
import json
import re
import time
import urllib.request

APP = "tls_fingerprint_threat_intel_for_splunk"
COLL = "tlsfp_intel"
KINDS = ("ja3", "ja3s", "ja4", "ja4s", "ja4h", "ja4x")
CATEGORIES = ("malware", "tool", "suspicious", "benign")
MD5 = re.compile(r"^[a-f0-9]{32}$")
JA4 = re.compile(r"^[tqd][0-9a-z]{2}[di][0-9]{2}[0-9]{2}[0-9a-z]{2}_[a-f0-9]{12}_[a-f0-9]{12}$")
# field names used by Zeek, Suricata (eve), Corelight, Arkime, ECS and common firewall add-ons
FIELDS = {"ja3": ["ja3", "ja3_hash", "tls.ja3.hash", "tls.client.ja3", "ssl.ja3", "ja3_md5"],
          "ja3s": ["ja3s", "ja3s_hash", "tls.ja3s.hash", "tls.server.ja3s", "ssl.ja3s"],
          "ja4": ["ja4", "tls.ja4", "tls.client.ja4", "ssl.ja4", "ja4_fingerprint"],
          "ja4s": ["ja4s", "tls.ja4s", "tls.server.ja4s"],
          "ja4h": ["ja4h", "http.ja4h"],
          "ja4x": ["ja4x", "tls.ja4x"]}
TLS = {"13": "1.3", "12": "1.2", "11": "1.1", "10": "1.0", "s3": "SSL 3", "s2": "SSL 2", "00": "unknown"}


def valid(kind, fp):
    fp = (fp or "").strip().lower()
    if kind in ("ja3", "ja3s"):
        return fp if MD5.match(fp) else None
    if kind == "ja4":
        return fp if JA4.match(fp) else None
    return fp if re.match(r"^[0-9a-z_]{10,80}$", fp) else None


def key(kind, fp):
    return "{}:{}".format(kind, fp)


def decode_ja4(fp):
    """JA4_a: t13d1516h2 -> protocol, TLS version, SNI, cipher count, extension count, ALPN."""
    if not fp or not JA4.match(fp):
        return {}
    a = fp.split("_")[0]
    return {"ja4_protocol": {"t": "TCP", "q": "QUIC", "d": "DTLS"}[a[0]], "ja4_tls": TLS.get(a[1:3], a[1:3]),
            "ja4_sni": "domain" if a[3] == "d" else "ip", "ja4_ciphers": int(a[4:6]), "ja4_extensions": int(a[6:8]), "ja4_alpn": a[8:10]}


def parse_feed(text, fmt, kind, label_field="", fp_field="", source="", category="malware"):
    """sslbl: '# ja3_md5,Firstseen,Lastseen,Listingreason' lines; csv: header row; json: list of objects."""
    now = int(time.time())
    out = []
    if fmt == "sslbl":
        rows = [r for r in csv.reader(io.StringIO(text)) if r and not r[0].startswith("#")]
        recs = [{"fp": r[0], "label": r[-1] if len(r) > 1 else "", "first": r[1] if len(r) > 2 else ""} for r in rows]
    elif fmt == "csv":
        recs = [{"fp": r.get(fp_field, ""), "label": r.get(label_field, "")} for r in csv.DictReader(io.StringIO(text))]
    elif fmt == "json":
        data = json.loads(text)
        data = data if isinstance(data, list) else data.get("data") or data.get("results") or []
        recs = [{"fp": str(r.get(fp_field) or ""), "label": str(r.get(label_field) or "")} for r in data if isinstance(r, dict)]
    else:
        raise ValueError("format must be sslbl, csv or json")
    for r in recs:
        fp = valid(kind, r["fp"])
        if fp:
            out.append({"_key": key(kind, fp), "fingerprint": fp, "kind": kind, "label": (r["label"] or "")[:200], "category": category,
                        "source": source, "first_seen": r.get("first", ""), "updated": now})
    return out


def fetch(url, timeout=60, proxy=""):
    handlers = [urllib.request.ProxyHandler({"https": proxy, "http": proxy})] if proxy else []
    req = urllib.request.Request(url, headers={"User-Agent": "tls-fingerprint-threat-intel-for-splunk/1.0"})
    with urllib.request.build_opener(*handlers).open(req, timeout=timeout) as r:
        return r.read(50 * 1024 * 1024).decode("utf-8", "replace")


def index(entries):
    return {(e.get("kind"), (e.get("fingerprint") or "").lower()): e for e in entries}


def fields_of(event, wanted=None):
    """[(kind, value)] for every fingerprint field present in the event (auto-detected or the given fields)."""
    out = []
    if wanted:
        for f in wanted:
            v = event.get(f)
            for x in (v if isinstance(v, list) else [v]):
                if x:
                    k = next((k for k in KINDS[::-1] if f.lower().endswith(k) or f.lower().endswith(k + "_hash") or ("." + k + ".") in f.lower()), None)
                    k = k or ("ja4" if JA4.match(str(x).lower()) else "ja3" if MD5.match(str(x).lower()) else None)
                    if k:
                        out.append((k, str(x).lower()))
        return out
    for k, names in FIELDS.items():
        for n in names:
            v = event.get(n)
            for x in (v if isinstance(v, list) else [v]):
                if x:
                    out.append((k, str(x).lower()))
    return out


def match(event, idx, wanted=None):
    found = fields_of(event, wanted)
    hits = [idx[f] for f in found if f in idx]
    hits.sort(key=lambda e: CATEGORIES.index(e.get("category")) if e.get("category") in CATEGORIES else 9)
    r = {"tlsfp_kind": ",".join(sorted({k for k, _ in found})), "tlsfp_fingerprint": ",".join(v for _, v in found)}
    ja4 = next((v for k, v in found if k == "ja4"), None)
    r.update(dict.fromkeys(("ja4_protocol", "ja4_tls", "ja4_sni", "ja4_ciphers", "ja4_extensions", "ja4_alpn"), ""))  # same columns on every event
    r.update(decode_ja4(ja4))
    if hits:
        h = hits[0]
        r.update(tlsfp_match=h["fingerprint"], tlsfp_match_kind=h["kind"], tlsfp_label=h.get("label", ""), tlsfp_category=h.get("category", ""),
                 tlsfp_source=h.get("source", ""))
    else:
        r.update(tlsfp_match="", tlsfp_match_kind="", tlsfp_label="", tlsfp_category="", tlsfp_source="")
    return r
