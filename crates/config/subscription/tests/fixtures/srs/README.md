# SRS Test Fixtures

`v1.srs` and `v2.srs` were compiled from the matching JSON files using the official `sing-box` 1.14.4 CLI:

```sh
sing-box rule-set compile v1.json -o v1.srs
sing-box rule-set compile v2.json -o v2.srs
```

The fixtures cover exact domains, IDN domains, both suffix semantics, keywords, IPv4/IPv6 CIDRs, ports, networks, processes, and nested/inverted logical rules. Version 1 uses the legacy suffix encoding; version 2 uses the newer suffix encoding. Unit tests also rewrite the v2 header to versions 3, 4, and 5 to verify backward-compatible decoding of existing fields, and assert that every truncated prefix fails to parse.

External real-world rule-sets are excluded from fixed fixtures and can be validated against the official CLI via ignored runtime tests.
