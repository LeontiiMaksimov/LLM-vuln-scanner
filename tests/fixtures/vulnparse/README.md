# vulnparse - scanner test fixture

A deliberately vulnerable TLV parser, used by `tests/test_e2e.py` to prove
that the scanner finds, reproduces and correctly ranks real bugs. **Do not
reuse this code.**

## Planted bugs (all reachable from `vp_parse_message`)

| # | Function | Bug | Trigger | Sanitizer report |
|---|----------|-----|---------|------------------|
| 1 | `vp_parse_name` (`src/vp_parse.c`) | NAME length is never compared with `VP_NAME_MAX`; `memcpy` overflows a 32-byte heap buffer | NAME record longer than 32 bytes | heap-buffer-overflow WRITE |
| 2 | `vp_parse_tag` (`src/vp_parse.c`) | off-by-one: `len > sizeof(tag)` allows `len == 8`, then `tag[len] = 0` | TAG record of exactly 8 bytes | stack-buffer-overflow WRITE |
| 3 | `vp_parse_blob` (`src/vp_parse.c`) | `len - VP_BLOB_HEADER` underflows for `len < 4`; `vp_checksum` then reads far out of bounds | BLOB record shorter than 4 bytes | heap-buffer-overflow READ in `vp_checksum` |

## Safe decoys (must NOT end up in a report as bugs)

* `vp_parse_label` - same shape as bug 1, with a correct bounds check.
* `vp_copy_bounded` (`src/vp_util.c`) - `strcpy` after an explicit length check.
* `vp_parse_count` - exact-length check.

## Layout

* `include/vp.h`, `src/*.c` - the library and a small CLI (`vpdump`).
* `fuzz/vp_fuzz_message.c` - a project-style libFuzzer harness, with an
  OSS-Fuzz-style seed corpus next to it.
* `samples/hello.vp` - a valid message.
