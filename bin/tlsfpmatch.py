"""... | tlsfpmatch [field="ja3,tls.ja4"]
Finds JA3/JA3S/JA4/JA4S/JA4H/JA4X fields (auto-detected), decodes JA4 and adds tlsfp_* fields from the intel store."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "lib"))
from splunklib.searchcommands import Configuration, Option, StreamingCommand, dispatch  # noqa: E402

import splunkrest as sr  # noqa: E402
import tlsfp_lib as tl  # noqa: E402


@Configuration(distributed=False)
class TlsFpMatchCommand(StreamingCommand):
    field = Option(require=False, default=None)

    def stream(self, records):
        try:
            idx = tl.index(sr.Rest(self.service).kv_list(tl.APP, tl.COLL))
        except Exception as e:
            self.write_error("tlsfpmatch: {}", e)
            return
        wanted = [f.strip() for f in self.field.split(",")] if self.field else None
        for r in records:
            r.update(tl.match(r, idx, wanted))
            yield r


if __name__ == "__main__":
    dispatch(TlsFpMatchCommand, sys.argv, sys.stdin, sys.stdout, __name__)
