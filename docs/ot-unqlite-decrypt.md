# Decrypt miio UnQLite `ot_config_*` (not a flash-image unpacker)

This repo does **not** crack vendor firmware `.bin` images. The only
documented decrypt path is the offline user-KDF used on Xiaomi miio
`config.db` UnQLite blobs: the `ot_config_*` records that
`scripts/ingest-identity.sh` can copy off a box you already operate.

Implementation: [`scripts/decrypt-unqlite-ot.py`](../scripts/decrypt-unqlite-ot.py).
It never opens a production path by itself (the database operand is required)
and never prints tokens / bind keys / UIDs in the clear (report + stdout
redact those fields).

## KDF

Given the per-device `device_key` (the `miot_key` / HMAC key for that DID):

```
aes_key = MD5(device_key)           # 16 bytes
aes_iv  = MD5(aes_key || device_key)
plaintext = AES-128-CBC-decrypt(aes_key, aes_iv, ciphertext)
          then PKCS#7 unpad
```

Same derivation as the module docstring on `decrypt-unqlite-ot.py`.
Decryption itself needs `pycryptodome` (`pip install pycryptodome`). Input
validation, UnQLite magic checks, and the redacted report writer run without
it.

## UnQLite framing (observed)

Values are not a standalone AES blob. After the ASCII key name
(`ot_config_mac`, `ot_config_token`, …) the file usually holds:

```
<keyname><value><crc32-ish 4 bytes><uint32 BE next_key_len>…
```

The extractor scans for the known names, then looks for a plausible
`next_key_len` (another `ot_config_*` length, or 8–40) so it can slice the
value. Short printable runs are treated as already-plaintext. Ciphertext is
trimmed by a 0–15 byte prefix so the remainder is a multiple of 16, then
tried with each candidate key.

Known keys:

`ot_config_miio_client_ver`, `ot_config_mac`, `ot_config_vendor`,
`ot_config_model`, `ot_config_token`, `ot_config_app_auto_ota_ability`,
`ot_config_offline_info`, `ot_config_uid`, `ot_config_country`,
`ot_config_bind_key`, `ot_config_did`.

## How to run

```sh
# 1. Capture a real miio ot config.db (UnQLite magic "unqlite…") via
#    scripts/ingest-identity.sh. Do not point this at DID 100000001 /
#    192.168.1.202 unless you have deliberately opened that identity gate.
#
# 2. Supply the matching device_key. Either a JSON list of
#    {src, field, value} records (ascii / hex / base64 spellings are all
#    tried) or raw bytes:

python3 scripts/decrypt-unqlite-ot.py path/to/config.db \
  --keys-json /tmp/xh_cfg_decrypt/all_cands.json \
  --extra-key-file /path/to/miot_key \
  --out /tmp/xh_cfg_decrypt/decrypt_report.json
```

Exit 0 still writes a report when no key matches (`decrypt_ok` is false).
`decrypt_ok` is true only when the best candidate scores ≥ 5 (a plausible
mac / vendor / model decrypt is worth 5; token-ish fields 2; other fields 1).

Step 2 is optional, and step 1 on its own is a real answer: fields a device
stored in clear are read without any key at all. So a run with no candidates —
no `--keys-json`, no `--extra-key-file`, or a `--keys-json` that is not there —
still reports every field it could read, under `best` with the label
`(no candidate key: plaintext fields only)`. That pass attempts nothing, so
`attempts_count` stays `0`, `score` stays `0` and `decrypt_ok` stays false: it
tells you what is readable, not that a key worked.

`note` says which of those happened, in one sentence — no records found, no
candidates supplied, no `pycryptodome` so nothing was attempted, none of the
*n* candidates matched, or one of them did. It is the only field in the report
written for a person rather than a parser, so read it against `decrypt_ok`
rather than instead of it.

The report is created `0600` with `O_NOFOLLOW` on the file and its immediate
parent, so a planted symlink at the default `/tmp/xh_cfg_decrypt/…` path is
refused. Token / key / uid / bind fields are redacted, but not identically in
the two sinks, because the two sinks are not equally protected:

- **the JSON report** keeps a three-character prefix
  (`PRESENT len=16 prefix=abc…`). That prefix is the reason the file is worth
  creating `0600` behind an `O_NOFOLLOW` on both the file and its parent.
- **stdout** gets the field name and the length only
  (`PRESENT len=16 (prefix in the report only)`). stdout has none of those
  guards and many more readers — terminal scrollback, a CI job's captured log,
  `tee`, `script` — and three characters is a third of a 16-character device
  token. The length plus the fact that `plausible()` accepted the plaintext is
  what tells you the candidate key worked; neither is a piece of the secret.

Fields that are not secrets (`mac`, `model`, `vendor`, `did`) print in full in
both, unchanged.

Progress lines on stdout are not the tool's output — the report is. So a closed
stdout (`… | head -1`) drops the remaining lines and still finishes writing the
report, rather than ending the run in a `BrokenPipeError` before it. The same
holds for the notes on stderr (`2>&1 | head -1`, `2>&1 | grep -q …`, a
supervisor that merges both streams and stops reading), and the exit status
stays the one the tool chose — `0` when the report was written, `1` for a
refusal, `2` for usage — rather than the `120` a failed flush at interpreter
shutdown would otherwise substitute.

Guards that fail fast (no traceback): empty / missing / non-file DB, size
over 64 MiB, magic that is not `unqlite`, blank CLI paths, oversized
`--keys-json` / `--extra-key-file`, `--out` that is a directory or a
symlink.

## What this is not

- Not a dump of a whole OpenWrt / Xiaomi flash image.
- Not a cab / TLV / handshake decoder.
- Not a way to recover a key you do not already have. Without the
  `device_key` for that DID the ciphertext stays ciphertext; the tool only
  scores candidates you pass in.
