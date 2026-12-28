JA3 JA4 TLS Fingerprint Threat Intel for Splunk

**Download:** [ja3-ja4-tls-fingerprint-threat-intel-for-splunk_110.tgz](https://github.com/zmour/tls_fingerprint_threat_intel_for_splunk/releases/latest)
===============================================

TLS client and server fingerprints as threat intelligence (idea ESSID-I-461).
- | tlsfpmatch auto-detects JA3, JA3S, JA4, JA4S, JA4H and JA4X fields (Zeek, Suricata eve, Corelight, Arkime, ECS
  names, or field="a,b"), decodes JA4 (protocol, TLS version, SNI type, cipher and extension counts, ALPN) and adds the
  intel match: tlsfp_match, tlsfp_label, tlsfp_category (malware, tool, suspicious, benign), tlsfp_source.
- Intel store: KV collection tlsfp_intel, fed by | tlsfp action=update from the feeds of tls_fingerprint_intel.conf
  (abuse.ch SSLBL JA3 list by default; add any CSV or JSON feed whose licence allows it) and by your own entries
  (| tlsfp action=add kind=ja4 fingerprint=... label=... category=tool).
- Saved searches: update intel feeds (daily, enabled; outbound HTTPS from the search head or proxy_url), malicious
  fingerprint seen (every 15 minutes, enabled), new fingerprint on a host (daily, disabled). Add an e-mail, Microsoft
  Teams or ServiceNow action.
- Macro tlsfp_events: events with a fingerprint field in every readable index; narrow it to your TLS sources.

Views (Dashboard Studio): TLS fingerprints (KPIs, 3D map hosts -> fingerprints, JA4 protocol/version/ALPN sankey,
matches per hour, most common fingerprints, malicious connections), Intel store (add an entry, dry run by default;
sources, feeds, entries), Guide.
The 3D map is the flowmap custom visualization (Splunk Cloud 10.1.2507+ / Enterprise 10.2+).
Intel data comes from third-party feeds under their own terms (abuse.ch SSLBL: CC0).
Support: ali.zemour@gmail.com

RELEASE NOTES
1.1.0
- New: tab bar with icons on every page.
- New: 3D flow map with stacked layers, icons, animated flows and incident badges (replaces the rotating graph).
- New icons.

## License

Apache-2.0. Bundled libraries keep their own license.
