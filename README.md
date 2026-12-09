# CVE-2018-25032 in zlib: patching a heap/global overflow by separating buffers

A one-process lab that shows **why** zlib 1.2.11 overflows while 1.2.12 does not — from the source diff to an AddressSanitizer stack, with a builder that fetches both versions and a generator for the trigger input.

## What the bug is

In 1.2.11, `deflate.c` overlays the pending output buffer with the symbol table:

```c
/* 1.2.11, deflate.c:329-341 */
overlay = (ushf *) ZALLOC(strm, s->lit_bufsize, sizeof(ush)+2);
s->pending_buf = (uchf *) overlay;
s->pending_buf_size = (ulg)s->lit_bufsize * (sizeof(ush)+2L);
...
s->d_buf = overlay + s->lit_bufsize/sizeof(ush);
s->l_buf = s->pending_buf + (1+sizeof(ush))*s->lit_bufsize;
```

`pending_buf` and the symbol arrays share one allocation. With `Z_FIXED` (no dynamic Huffman) and a stream of **long-distance matches**, the symbol write runs past the region the output side reserved → `global-buffer-overflow`.

1.2.12 removes the overlay:

```c
/* 1.2.12, deflate.c:366-377 */
s->pending_buf = (uchf *) ZALLOC(strm, s->lit_bufsize, 4);
s->pending_buf_size = (ulg)s->lit_bufsize * 4;
...
s->sym_buf = s->pending_buf + s->lit_bufsize;
s->sym_end = (s->lit_bufsize - 1) * 3;
```

Symbols now get their own 3-byte-per-entry region with an explicit `sym_end` bound.

## Reproduce

```bash
./run.sh            # builds 1.2.11 & 1.2.12 with ASAN, generates input, runs both
```

Real output:

```
before: exit=1 AddressSanitizer: global-buffer-overflow trees.c:1091
after : exit=0 ret=1 in=9000000 out=143749
LAB05_PATCHDIFF: PASS (1.2.11 崩 / 1.2.12 通过)
```

ASAN frame:

```
==287==ERROR: AddressSanitizer: global-buffer-overflow on address 0x604b01a24745 ...
    #0 0x604b01a1e106 in compress_block /opt/relab/zlib-1.2.11/trees.c:1091
    #1 0x604b01a20daf in _tr_flush_block /opt/relab/zlib-1.2.11/trees.c:979
```

Input: 9,000,000 bytes of highly repetitive data (`gen.py`), compressed with `Z_FIXED`; 1.2.12 produces 143,749 bytes and `Z_STREAM_END`.

## Why a source diff beats “CVE exists” for reversing practice

- The crash is a **layout bug**, not a logic bug: the same code path is correct until the allocation scheme changes. Bisecting `deflate.c` locally teaches exactly what a patch-level diff should show.
- `trees.c:1091` + `_tr_flush_block` is a stable fingerprint: if you see this frame on 1.2.11, you know the build uses the overlay scheme.
- It gives a concrete regression test: a 40-line C program that returns `exit=1` on the old version and `exit=0` on the new one.

## Limits

- x86-64 Linux, gcc 13/ASAN only; not a proof of exploitability.
- Trigger tuning (`Z_FIXED` + distance pattern) matters; other inputs may not crash 1.2.11 reliably.
- 1.2.12's `sym_end` bound is not audited further here.

MIT. Vendored sources are fetched by `run.sh` from zlib.net, not committed.
