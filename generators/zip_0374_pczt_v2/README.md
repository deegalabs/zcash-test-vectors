<!-- SPDX-License-Identifier: MIT OR Apache-2.0 -->
# Synthetic PCZT v2 vectors for ZIP 374 (Orchard and Ironwood actions)

These vectors go with a proposed amendment of ZIP 374 that makes the v2 encoding of Orchard and Ironwood actions match the `pczt` crate from 0.8.0 to 0.11.0 (zcash/zips#1592): option tags on `cv_net`, `nullifier`, `rk` and `cmx`, the `EncCiphertext` enum, and the Redactor's compacted action fields.

Every key, seed and outpoint is a constant. Nothing here ever held funds or came from a chain.

## Files

| path | what |
|---|---|
| `test-vectors/json/zip_0374_pczt_v2.json` | 78 vectors, 3 round-trip records and an `api_checks` array, made with `pczt =0.11.0` |
| `test-vectors/json/zip_0374_pczt_v2_pczt_0_8_0.json` | what `pczt =0.8.0` does with each vector and round trip |
| `generators/zip_0374_pczt_v2/gen/` | the generator (Rust) |
| `generators/zip_0374_pczt_v2/check080/` | the 0.8.0 checker (Rust) |

sha256:

- `zip_0374_pczt_v2.json`: `23e2ba37a891626c09b73b529f616e7a87022b40b623f238545d3c60218c0484`
- `zip_0374_pczt_v2_pczt_0_8_0.json`: `bb0f481c35d1c2e790cc56ccfc7055b00d80d0ef299b894ae2735cb2905fc889`

## Versions

Generator, from `gen/Cargo.lock`:

| item | version |
|---|---|
| pczt | =0.11.0 (features orchard, sapling, transparent, zcp-builder) |
| orchard | 0.17.0 |
| zcash_primitives | 0.32.1 (transparent-inputs) |
| zcash_protocol | 0.12.1 (local-consensus) |
| zcash_transparent | 0.13.1 |
| zcash_note_encryption | 0.5.1 |
| sapling-crypto | 0.10.0 |
| postcard | 1.2.0 |
| rustc / cargo | 1.99.0 |

Checker, from `check080/Cargo.lock`: pczt =0.8.0 (features orchard, sapling, transparent), orchard 0.15.5, zcash_protocol 0.10.6, postcard 1.2.0.

## Method

The generator builds transactions with `zcash_primitives::transaction::builder::Builder` on a `LocalNetwork` and turns them into PCZTs with `Creator::build_from_parts`.

- **Input:** one fake transparent P2PKH coin of 1,000,000 zat. The outpoint is `[0x5a;32]:0` and the secp256k1 key is `[0x21;32]`.
- **Shielded outputs**, all to the address of the Orchard spending key `[0x11;32]`:
  - A: 40,000 zat with an all-zero memo, which strips to length 0;
  - B: 30,000 zat with a 512-byte memo, byte i = i%250+1, so every byte is non-zero;
  - in the two memo bases only, C: 20,000 zat, memo `F6` followed by 511 zero bytes (stripped length 1), and D: 10,000 zat, memo `zip 374 vector` (stripped length 14).
- **Change:** transparent, so the PCZT balances under ZIP 317.
- **Randomness:** `ChaCha20Rng::from_seed([seed;32])`, seed 7 (Orchard), 8 (Ironwood), 9 (V7), 10 (Orchard memo base) and 11 (Ironwood memo base).
- **Slots:** the Orchard slot is a V5 PCZT at NU6.2 and the Ironwood slot a V6 PCZT at NU6.3. The builder refuses Orchard outputs from NU6.3 on (`OrchardRecipient(CrossAddressDisabled)`).
- **Variants:** made with the crate's own `Redactor` (`clear_cv_net`, `clear_cmx`, `replace_enc_ciphertext_with_decrypted_memo_plaintext`, `compact_resolvable_fields`), then encoded with `pczt::v2::Pczt::try_from(..).serialize()`, which forces v2.
- **Negatives:** each one changes a positive vector at a computed offset. The generator finds the offset by searching for the field's value, asserts that it occurs once, and checks the tag byte before it. Each vector records its offset and the reason.
- **Checks:** every vector goes through `Pczt::parse` and, if that succeeds, `Pczt::resolve_fields`. Both results are recorded in Debug form. A vector of kind `observation` has no expected result: it records what the crate does where ZIP 374 does not say what a decoder must do.

The run is deterministic: two runs gave the same sha256.

## Vectors (per slot, Orchard and Ironwood)

78 vectors: 70 match their expected result and 8 are observations.

**Positives and controls:**

| vector | result |
|---|---|
| full-encrypted | parse Ok, resolve Ok |
| cv_net-none | Ok / Ok |
| cmx-none | Ok / Ok |
| memo-plaintext-empty | Ok / Ok |
| memo-plaintext-512 (last byte non-zero) | Ok / Ok |
| mixed-compact-and-full (action 0 compacted) | Ok / Ok |
| compact_resolvable_fields | Ok / Ok |
| memo-plaintext-f6 (stripped length 1) | Ok / Ok |
| memo-plaintext-text (stripped length 14) | Ok / Ok |
| memo-base-full-encrypted | Ok / Ok |
| control-epk-flip-on-encrypted | Ok / Ok |
| control-memo-content-changed | Ok / Ok, and the resolved ciphertext differs from the original |

Every positive also records `resolved_bundle_equals_original: true`.

**Decode negatives:**

| vector | change | result |
|---|---|---|
| nullifier-tag-00 | tag and 32 bytes replaced by `00` | `MissingRequiredField("orchard.actions[].spend.nullifier")` |
| nullifier-tag-00-in-place | tag flipped only | `Invalid(DeserializeBadOption)` |
| rk-tag-00 | same as nullifier-tag-00, on rk | `MissingRequiredField("orchard.actions[].spend.rk")` |
| option-tag-02 | cv_net tag `01` to `02` | `Invalid(DeserializeBadOption)` |
| option-tag-02-nullifier, option-tag-02-rk, option-tag-02-cmx | same, on that field | `Invalid(DeserializeBadOption)` |
| enc_ciphertext-discriminant-2, enc_ciphertext-discriminant-03, enc_ciphertext-discriminant-7f | discriminant `00` to `02`, `03`, `7f` | `Invalid(SerdeDeCustom)` |
| enc_ciphertext-discriminant-128-two-byte | `00` to `80 01` | `Invalid(SerdeDeCustom)` |
| memo-plaintext-len-513 | MemoPlaintext of 513 bytes | `Invalid(SerdeDeCustom)` |
| memo-plaintext-trailing-00 | last memo byte set to `00` | `Invalid(SerdeDeCustom)` |

The error strings read `orchard.actions[]` in the Ironwood slot too. An unknown discriminant, a MemoPlaintext over 512 bytes and a MemoPlaintext whose last byte is zero all give `SerdeDeCustom`; the error does not say which one failed.

**Role-level:** `role-level-epk-mismatch` parses Ok and `resolve_fields` gives `Err(InvalidEncCiphertext)`.

**Observations:**

| vector | change | what pczt 0.11.0 does |
|---|---|---|
| enc_ciphertext-discriminant-0-non-canonical | `00` to `80 00` | Ok / Ok |
| memo-plaintext-discriminant-1-non-canonical | `01` to `81 00` | Ok / Ok |
| encrypted-len-minus-1 | Encrypted length 580 to 579 | Ok / Ok |
| encrypted-len-plus-1 | 580 to 581 | Ok / Ok |

So the decoder accepts a non-minimal varint for the discriminant (ZIP 374 allows this: MAY, in the `varint` definition), and checks no Encrypted length at decode or at `resolve_fields`.

**Restore failures:** each clears one field with the `Redactor` on a bundle that needs it to restore what was compacted. All parse Ok, and `resolve_fields` fails:

| vector | resolve error |
|---|---|
| restore-fails-cv_net-none-no-rcv | `InvalidValueCommitment` |
| restore-fails-cv_net-none-no-spend.value | `InvalidValueCommitment` |
| restore-fails-cv_net-none-no-output.value | `InvalidValueCommitment` |
| restore-fails-cmx-none-no-output.recipient | `InvalidExtractedNoteCommitment` |
| restore-fails-cmx-none-no-output.value | `InvalidExtractedNoteCommitment` |
| restore-fails-cmx-none-no-output.rseed | `InvalidExtractedNoteCommitment` |
| restore-fails-memo-plaintext-512-no-output.rseed | `InvalidRandomSeed` |

Controls: the same clears of rcv and output.rseed on the full bundle (`control-full-no-rcv`, `control-full-no-output.rseed`) give Ok / Ok.

## Round trips

- **v2:** compact both bundles, serialize as v2, parse, resolve. The bundles then equal the original, and the v2 bytes of the resolved PCZT equal those of the original. This holds for both slots.
- **v3 (V7, Ironwood):** the v3 encoding of a compacted PCZT equals the v3 encoding of the original, with or without an explicit resolve, because the v3 encoder resolves first. Parsing and re-encoding gives the same bytes.
- **v2 of a V7 PCZT:** refused with `UnsupportedTxVersion`.

## `api_checks`

**v1** (`pczt::v1::Pczt::try_from`): the full Orchard PCZT encodes (4710 bytes); any PCZT with an absent cv_net, an absent cmx or a MemoPlaintext is refused with `RequiresV2`. Every Ironwood PCZT is refused with `UnsupportedTxVersion`. `serialize_with_version` of a compacted PCZT picks v2 in both slots.

**Combiner**, per slot:

| inputs | result |
|---|---|
| cv_net-none + full | Ok, equals full |
| cmx-none + full | Ok, equals full |
| cv_net-none + cmx-none | Ok, equals full |
| compacted + full, both orders | `DataMismatch` |
| parsed(compacted) + parsed(full) | `DataMismatch` |
| resolve_fields(compacted) + full | Ok, equals full |
| memo-plaintext + encrypted, same action | `DataMismatch` |
| memo-plaintext + memo-plaintext | Ok |

**v3** of the V7 Ironwood PCZT: the compacted PCZT encodes (4685 bytes); with rcv, output.value, output.recipient or output.rseed cleared on action 0 it is refused with `UnresolvedOrchardFields`; the same clears on the full PCZT encode.

## Where a v2 parse resolves fields (pczt 0.11.0)

It does not. `Pczt::parse` (v2 branch, `src/lib.rs:752`) ends in `v2::Pczt::into_logical` and `validate()` (`src/validation.rs:142`), which checks the global flags, repeated outpoints, PQ transparent items outside v7 and Sapling witness positions, and no Orchard or Ironwood field; an absent nullifier or rk gives `MissingRequiredField` (`src/orchard.rs:1136`, `:1139`). Resolution happens in `Bundle::resolve_fields` (`src/orchard.rs:2298`, which `Pczt::resolve_fields` at `src/lib.rs:811` calls), in the role-level parse `into_parsed_inner` (`src/orchard.rs:2385`), and in the v3 encoder (`src/orchard/v3.rs:30`).

## pczt 0.8.0

- All 78 vectors decode the same way as with 0.11.0 (Ok against Ok, the same error variant against the same error), and `resolve_fields` gives the same result for every vector that decodes.
- Each vector that decodes re-serializes to its own bytes, except the two non-canonical observations per slot, which re-serialize to different bytes (inferred to be the canonical encoding; not compared).
- The v2 round-trip encodings parse and resolve. The v3 encoding is refused with `UnknownVersion(3)`: 0.8.0 has no v3.

## Not covered

1. An Orchard bundle in a V6 or V7 PCZT (refused by the builder); the v3 checks cover Ironwood only.
2. A real spend: all spends are the builder's dummy spends.
3. Where a wrong Encrypted length is refused after decode.
4. pczt versions between 0.8.0 and 0.11.0: the two ends agree, so the intermediates were not run.

## Reproduce

From `generators/zip_0374_pczt_v2/`:

```sh
(cd gen && CARGO_TARGET_DIR=../target-gen cargo build --release)
./target-gen/release/v1592-gen2 vectors.json
(cd check080 && CARGO_TARGET_DIR=../target-080 cargo build --release)
./target-080/release/v1592-check080 vectors.json check080.json
sha256sum vectors.json check080.json
```

The two files should match `test-vectors/json/zip_0374_pczt_v2.json` and `zip_0374_pczt_v2_pczt_0_8_0.json`.

## Licence

MIT OR Apache-2.0, at your option, like the rest of this repository.
