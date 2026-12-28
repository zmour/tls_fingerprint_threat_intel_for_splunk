"""| tlsfp action=list|stats|feeds          | tlsfp action=update [feed=<name>] [dryrun=false]
   | tlsfp action=add kind=ja4 fingerprint=<fp> label="<name>" [category=malware|tool|suspicious|benign]   | tlsfp action=remove kind=.. fingerprint=.."""
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from splunklib.searchcommands import Configuration, GeneratingCommand, Option, dispatch, validators  # noqa: E402

import splunkrest as sr  # noqa: E402
import tlsfp_lib as tl  # noqa: E402


def feeds(rest):
    out = []
    for e in rest.entries("/servicesNS/nobody/{}/configs/conf-tls_fingerprint_intel".format(tl.APP)):
        if e["name"].startswith("feed:"):
            c = e.get("content") or {}
            out.append(dict({k: v for k, v in c.items() if not k.startswith("eai:")}, name=e["name"][5:]))
    return out


@Configuration(distributed=False, type="reporting")
class TlsFpCommand(GeneratingCommand):
    action = Option(require=False, default="list", validate=validators.Set("list", "stats", "feeds", "update", "add", "remove"))
    feed = Option(require=False, default=None)
    kind = Option(require=False, default="ja4", validate=validators.Set(*tl.KINDS))
    fingerprint = Option(require=False, default="")
    label = Option(require=False, default="")
    category = Option(require=False, default="malware", validate=validators.Set(*tl.CATEGORIES))
    dryrun = Option(require=False, default=False, validate=validators.Boolean())

    def generate(self):
        rest = sr.Rest(self.service)
        if self.action == "feeds":
            for f in feeds(rest):
                yield {k: f.get(k, "") for k in ("name", "url", "kind", "format", "category", "disabled")}
            return
        if self.action == "update":
            for f in feeds(rest):
                if (self.feed and f["name"] != self.feed) or (not self.feed and str(f.get("disabled", "0")).lower() in ("1", "true")):
                    continue
                row = {"feed": f["name"], "url": f.get("url"), "kind": f.get("kind")}
                try:
                    recs = tl.parse_feed(tl.fetch(f["url"], proxy=f.get("proxy_url") or ""), f.get("format", "csv"), f.get("kind", "ja3"),
                                         f.get("label_field", ""), f.get("fingerprint_field", ""), "feed:" + f["name"], f.get("category", "malware"))
                    if not self.dryrun:
                        rest.kv_batch(tl.APP, tl.COLL, recs)
                    row.update(tlsfp_status="planned" if self.dryrun else "updated", fingerprints=len(recs))
                except Exception as e:
                    row.update(tlsfp_status="failed", fingerprints=0, detail=str(e)[:300])
                yield row
            return
        if self.action in ("add", "remove"):
            fp = tl.valid(self.kind, self.fingerprint)
            if not fp:
                self.write_error("tlsfp: invalid {} fingerprint", self.kind)
                return
            k = tl.key(self.kind, fp)
            if self.action == "add":
                if not self.label:
                    self.write_error("tlsfp: label= is required")
                    return
                doc = {"_key": k, "fingerprint": fp, "kind": self.kind, "label": self.label, "category": self.category,
                       "source": "manual:" + self.metadata.searchinfo.username, "first_seen": "", "updated": int(time.time())}
                if not self.dryrun:
                    rest.kv_save(tl.APP, tl.COLL, doc)
                yield dict(doc, tlsfp_status="planned" if self.dryrun else "added")
            else:
                if not self.dryrun:
                    rest.kv_delete(tl.APP, tl.COLL, k)
                yield {"fingerprint": fp, "kind": self.kind, "tlsfp_status": "planned" if self.dryrun else "removed"}
            return
        entries = rest.kv_list(tl.APP, tl.COLL)
        if self.action == "stats":
            agg = {}
            for e in entries:
                a = agg.setdefault((e.get("source"), e.get("kind"), e.get("category")), {"count": 0, "updated": 0})
                a["count"] += 1
                a["updated"] = max(a["updated"], int(e.get("updated") or 0))
            for (s, k, c), a in sorted(agg.items()):
                yield {"source": s, "kind": k, "category": c, "count": a["count"], "updated": a["updated"]}
            return
        for e in entries:
            yield {k: e.get(k, "") for k in ("fingerprint", "kind", "label", "category", "source", "first_seen", "updated")}


if __name__ == "__main__":
    dispatch(TlsFpCommand, sys.argv, sys.stdin, sys.stdout, __name__)
