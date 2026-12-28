# RUNE v2 persistent-register prototype

## SIMD operand census

Before implementation, `cargo run -p hex-magic --example xmm -- .cache/openttd/openttd.exe` linearly decoded the OpenTTD 16.0 Win64 PE .text section (SHA-256 of the file `90c82ddd0136088cd705c95cbe3e249dd9455a5a2fc142693286e23b118e0af7`). Each explicit register operand counts once, including repeated operands. This is a static estimate. Embedded data may decode as instructions and hot loops have no extra weight.

| XMM | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Operands | 75,636 | 25,848 | 8,736 | 5,881 | 4,162 | 3,012 | 5,675 | 2,995 | 1,781 | 1,477 | 1,196 | 935 | 663 | 535 | 432 | 365 |

XMM0–13 cover 138,532 of 139,329 operands (99.43%). XMM14 and XMM15 are the least referenced pair. Keeping them in GuestState leaves v14 and v15 for temporary vectors.
