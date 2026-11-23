# Official Wintun 0.14.1 origin (verified 2026-11-15)

This directory vendors only `include/wintun.h` and `LICENSE.txt` copied from the official
zip after a byte-for-byte hash check. Official `wintun.dll` files are **not** in this
tree and were not loaded or installed.

## What was fetched

- Page: https://www.wintun.net/ at 2026-11-15 17:16 CST (Asia/Shanghai)
- The live HTML contained:
  `Download Wintun 0.14.1` and `SHA2-256: 07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`
- Zip: https://www.wintun.net/builds/wintun-0.14.1.zip
- `sha256sum` of the downloaded zip:
  `07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`
- Published hash and computed hash were identical.

## Extracted file SHA-256 (from the verified zip, files not executed)

See `PIN.json`. The header copy in this tree must stay
`510a5984fbf73efd21a61ada60edfe05e1a38a77c8c47f6d62e0ab1cdbdd460f`.
The license copy must stay
`183adac21e7d96c508c8fd34d394b7b6708bc81564ad1bad61ab66143a008cd2`.

`wintun.h` is SPDX `GPL-2.0 OR MIT`. `LICENSE.txt` is the Prebuilt Binaries License
that applies to official `wintun.dll` files. The DLL may be placed beside the agent
later only as the exact official file, used only through this official header, after
hash verification. This tree does not redistribute those DLLs.

A snapshot of the official page (for audit) is outside the product tree:
`/workspace/lexis-test/production-readiness/cache/wintun-0.14.1/upstream/`.
