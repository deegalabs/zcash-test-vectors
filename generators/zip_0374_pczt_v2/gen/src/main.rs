// SPDX-License-Identifier: MIT OR Apache-2.0
//! Synthetic PCZT v2 test vectors for the ZIP 374 amendment (scratch).
//!
//! Fixed seeds only. Keys are constants, the transparent coin is a made-up
//! outpoint, nothing here has ever held funds or touched a chain.

use orchard::keys::{FullViewingKey, Scope, SpendingKey};
use orchard::note::NoteVersion;
use pczt::Pczt;
use pczt::orchard::EncCiphertext;
use pczt::roles::{creator::Creator, redactor::Redactor};
use rand_chacha::ChaCha20Rng;
use rand_core::SeedableRng;
use serde_json::{Value, json};
use transparent::address::TransparentAddress;
use transparent::bundle::{OutPoint, TxOut};
use zcash_primitives::transaction::TxVersion;
use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding, PcztResult};
use zcash_primitives::transaction::fees::zip317;
use zcash_protocol::consensus::{BlockHeight, NetworkUpgrade};
use zcash_protocol::local_consensus::LocalNetwork;
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Slot {
    Orchard,
    Ironwood,
}

impl Slot {
    fn name(self) -> &'static str {
        match self {
            Slot::Orchard => "orchard",
            Slot::Ironwood => "ironwood",
        }
    }
}

fn base_net(through_nu6_3: bool) -> LocalNetwork {
    let mut ups = vec![
        (NetworkUpgrade::Overwinter, BlockHeight::from_u32(1)),
        (NetworkUpgrade::Sapling, BlockHeight::from_u32(2)),
        (NetworkUpgrade::Blossom, BlockHeight::from_u32(3)),
        (NetworkUpgrade::Heartwood, BlockHeight::from_u32(4)),
        (NetworkUpgrade::Canopy, BlockHeight::from_u32(5)),
        (NetworkUpgrade::Nu5, BlockHeight::from_u32(6)),
        (NetworkUpgrade::Nu6, BlockHeight::from_u32(7)),
        (NetworkUpgrade::Nu6_1, BlockHeight::from_u32(8)),
        (NetworkUpgrade::Nu6_2, BlockHeight::from_u32(9)),
    ];
    if through_nu6_3 {
        ups.push((NetworkUpgrade::Nu6_3, BlockHeight::from_u32(10)));
    }
    LocalNetwork::new(&ups).expect("ordered")
}

fn nu8_net() -> LocalNetwork {
    base_net(true)
        .activating_through(NetworkUpgrade::Nu7, BlockHeight::from_u32(11))
        .and_then(|n| n.activating_through(NetworkUpgrade::Nu8, BlockHeight::from_u32(12)))
        .expect("ordered")
}

#[derive(Clone)]
struct Spec {
    label: &'static str,
    params: LocalNetwork,
    height: u32,
    orchard: bool,
    ironwood: bool,
    v7: bool,
    seed: u8,
    extra_memos: bool,
}

const COIN: u64 = 1_000_000;
const OUT_A: u64 = 40_000; // zero memo
const OUT_B: u64 = 30_000; // 512-byte memo, non-zero last byte
const OUT_C: u64 = 20_000; // memo 0xF6 then zeros (F14)
const OUT_D: u64 = 10_000; // short text memo (F14)

fn memo_full() -> [u8; 512] {
    let mut m = [0u8; 512];
    for (i, b) in m.iter_mut().enumerate() {
        *b = (i % 250 + 1) as u8;
    }
    m
}

fn make(spec: &Spec, change: u64) -> Result<Builder<LocalNetwork, ()>, String> {
    let sk = secp256k1::SecretKey::from_secret_bytes([0x21; 32]).map_err(|e| format!("{e:?}"))?;
    let pk = sk.public_key();
    let taddr = TransparentAddress::from_pubkey(&pk);
    let ask = SpendingKey::from_bytes([0x11; 32]).unwrap();
    let fvk = FullViewingKey::from(&ask);
    let ovk = fvk.to_ovk(Scope::External);
    let recipient = fvk.address_at(0u32, Scope::External);
    let zero_memo = MemoBytes::from_bytes(&[0u8; 512]).map_err(|e| format!("{e:?}"))?;
    let full_memo = MemoBytes::from_bytes(&memo_full()).map_err(|e| format!("{e:?}"))?;
    let mut f6 = [0u8; 512];
    f6[0] = 0xF6;
    let f6_memo = MemoBytes::from_bytes(&f6).map_err(|e| format!("{e:?}"))?;
    let text_memo = MemoBytes::from_bytes(f14::MEMO_TEXT).map_err(|e| format!("{e:?}"))?;

    let mut b = Builder::new(
        spec.params.clone(),
        BlockHeight::from_u32(spec.height),
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: spec.orchard.then(orchard::Anchor::empty_tree),
            ironwood_anchor: spec.ironwood.then(orchard::Anchor::empty_tree),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        },
    );
    if spec.v7 {
        b.propose_version::<zip317::FeeRule>(TxVersion::V7)
            .map_err(|e| format!("propose_version: {e:?}"))?;
    }
    b.add_transparent_p2pkh_input(
        pk,
        OutPoint::new([0x5a; 32], 0),
        TxOut::new(Zatoshis::const_from_u64(COIN), taddr.script().into()),
    )
    .map_err(|e| format!("t-in: {e:?}"))?;
    if spec.orchard {
        b.add_orchard_output::<zip317::FeeRule>(Some(ovk.clone()), recipient, Zatoshis::const_from_u64(OUT_A), zero_memo.clone())
            .map_err(|e| format!("orchard out A: {e:?}"))?;
        b.add_orchard_output::<zip317::FeeRule>(Some(ovk.clone()), recipient, Zatoshis::const_from_u64(OUT_B), full_memo.clone())
            .map_err(|e| format!("orchard out B: {e:?}"))?;
        if spec.extra_memos {
            b.add_orchard_output::<zip317::FeeRule>(Some(ovk.clone()), recipient, Zatoshis::const_from_u64(OUT_C), f6_memo.clone())
                .map_err(|e| format!("orchard out C: {e:?}"))?;
            b.add_orchard_output::<zip317::FeeRule>(Some(ovk.clone()), recipient, Zatoshis::const_from_u64(OUT_D), text_memo.clone())
                .map_err(|e| format!("orchard out D: {e:?}"))?;
        }
    }
    if spec.ironwood {
        b.add_ironwood_output::<zip317::FeeRule>(Some(ovk.clone()), recipient, Zatoshis::const_from_u64(OUT_A), zero_memo.clone())
            .map_err(|e| format!("ironwood out A: {e:?}"))?;
        b.add_ironwood_output::<zip317::FeeRule>(Some(ovk.clone()), recipient, Zatoshis::const_from_u64(OUT_B), full_memo.clone())
            .map_err(|e| format!("ironwood out B: {e:?}"))?;
        if spec.extra_memos {
            b.add_ironwood_output::<zip317::FeeRule>(Some(ovk.clone()), recipient, Zatoshis::const_from_u64(OUT_C), f6_memo.clone())
                .map_err(|e| format!("ironwood out C: {e:?}"))?;
            b.add_ironwood_output::<zip317::FeeRule>(Some(ovk.clone()), recipient, Zatoshis::const_from_u64(OUT_D), text_memo.clone())
                .map_err(|e| format!("ironwood out D: {e:?}"))?;
        }
    }
    b.add_transparent_output(&taddr, Zatoshis::const_from_u64(change))
        .map_err(|e| format!("t-out: {e:?}"))?;
    Ok(b)
}

fn build(spec: &Spec) -> Result<Pczt, String> {
    let fee = make(spec, 1)?
        .get_fee(&zip317::FeeRule::standard())
        .map_err(|e| format!("get_fee: {e:?}"))?;
    let pools = spec.orchard as u64 + spec.ironwood as u64;
    let per_pool = OUT_A + OUT_B + if spec.extra_memos { OUT_C + OUT_D } else { 0 };
    let change = COIN - pools * per_pool - u64::from(fee);
    let b = make(spec, change)?;
    let PcztResult { pczt_parts, .. } = b
        .build_for_pczt(ChaCha20Rng::from_seed([spec.seed; 32]), &zip317::FeeRule::standard())
        .map_err(|e| format!("build_for_pczt: {e:?}"))?;
    Creator::build_from_parts(pczt_parts).map_err(|e| format!("build_from_parts: {e:?}"))
}

fn bundle(p: &Pczt, s: Slot) -> &pczt::orchard::Bundle {
    match s {
        Slot::Orchard => p.orchard(),
        Slot::Ironwood => p.ironwood(),
    }
}

macro_rules! redact {
    ($p:expr, $slot:expr, $f:expr) => {{
        let r = Redactor::new($p.clone()).expect("valid PCZT");
        match $slot {
            Slot::Orchard => r.redact_orchard_with($f),
            Slot::Ironwood => r.redact_ironwood_with($f),
        }
        .finish()
    }};
}

mod f14;

fn v2(p: &Pczt) -> Vec<u8> {
    pczt::v2::Pczt::try_from(p.clone()).expect("v2 encodable").serialize()
}

fn find_unique(hay: &[u8], needle: &[u8]) -> usize {
    let hits: Vec<usize> = hay
        .windows(needle.len())
        .enumerate()
        .filter(|(_, w)| *w == needle)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(hits.len(), 1, "needle must occur exactly once");
    hits[0]
}

fn err<E: std::fmt::Debug>(e: E) -> String {
    format!("Err({e:?})")
}

/// Runs the crate parser, and if it parses, the explicit resolve step.
fn evaluate(bytes: &[u8]) -> (String, Option<String>, Option<Pczt>) {
    match Pczt::parse(bytes) {
        Err(e) => (err(e), None, None),
        Ok(p) => {
            let mut r = p.clone();
            let res = match r.resolve_fields() {
                Ok(()) => "Ok".to_string(),
                Err(e) => err(e),
            };
            let resolved = if res == "Ok" { Some(r) } else { None };
            ("Ok".to_string(), Some(res), resolved)
        }
    }
}

fn enc_kind(a: &pczt::orchard::Action) -> String {
    match a.output().enc_ciphertext() {
        EncCiphertext::Encrypted(c) => format!("Encrypted({} bytes)", c.len()),
        EncCiphertext::MemoPlaintext(m) => format!("MemoPlaintext({} bytes)", m.as_stripped_bytes().len()),
    }
}

fn describe(p: &Pczt, s: Slot) -> Value {
    let b = bundle(p, s);
    Value::Array(
        b.actions()
            .iter()
            .enumerate()
            .map(|(i, a)| {
                json!({
                    "action": i,
                    "cv_net": if a.cv_net().is_some() { "Some" } else { "None" },
                    "cmx": if a.output().cmx().is_some() { "Some" } else { "None" },
                    "enc_ciphertext": enc_kind(a),
                })
            })
            .collect(),
    )
}

/// Which note version decrypts this slot's outputs.
fn note_version_for(p: &Pczt, s: Slot) -> Option<NoteVersion> {
    for nv in [NoteVersion::V2, NoteVersion::V3] {
        let q = redact!(p, s, |mut r| r.redact_actions(|mut a| a.replace_enc_ciphertext_with_decrypted_memo_plaintext(nv)));
        if bundle(&q, s)
            .actions()
            .iter()
            .all(|a| matches!(a.output().enc_ciphertext(), EncCiphertext::MemoPlaintext(_)))
        {
            return Some(nv);
        }
    }
    None
}

struct Out {
    vectors: Vec<Value>,
    notes: Vec<String>,
}

impl Out {
    #[allow(clippy::too_many_arguments)]
    fn push(
        &mut self,
        name: String,
        slot: Slot,
        kind: &str,
        bytes: &[u8],
        expected_decode: &str,
        expected_resolve: Option<&str>,
        covers: &str,
        mutation: Value,
        extra: Value,
    ) -> (String, Option<String>) {
        let (dec, res, _) = evaluate(bytes);
        let dec_ok = if expected_decode == "Ok" {
            dec == "Ok"
        } else {
            dec.starts_with(expected_decode)
        };
        let res_ok = match (expected_resolve, &res) {
            (None, _) => true,
            (Some(e), Some(r)) => r.starts_with(e),
            (Some(_), None) => false,
        };
        self.vectors.push(json!({
            "name": name,
            "slot": slot.name(),
            "kind": kind,
            "encoding": "PCZT v2",
            "len": bytes.len(),
            "hex": hex::encode(bytes),
            "expected_decode": expected_decode,
            "actual_decode": dec,
            "expected_resolve_fields": expected_resolve,
            "actual_resolve_fields": res,
            "matches_expectation": dec_ok && res_ok,
            "covers": covers,
            "mutation": mutation,
            "extra": extra,
        }));
        (dec, res)
    }
}

fn run_slot(out: &mut Out, base: &Pczt, s: Slot, tx_label: &str) {
    let sn = s.name();
    let Some(nv) = note_version_for(base, s) else {
        out.notes.push(format!("{sn}: no note version decrypts the outputs; memo vectors skipped"));
        return;
    };
    out.notes.push(format!("{sn} slot ({tx_label}): outputs decrypt with NoteVersion::{nv:?}"));
    let full = v2(base);
    let orig_bundle = bundle(base, s).clone();

    // Locate the actions carrying each memo.
    let dec = redact!(base, s, |mut r| r.redact_actions(|mut a| a.replace_enc_ciphertext_with_decrypted_memo_plaintext(nv)));
    let lens: Vec<usize> = bundle(&dec, s)
        .actions()
        .iter()
        .map(|a| match a.output().enc_ciphertext() {
            EncCiphertext::MemoPlaintext(m) => m.as_stripped_bytes().len(),
            _ => usize::MAX,
        })
        .collect();
    let i_empty = lens.iter().position(|l| *l == 0).expect("an empty-memo action");
    let i_full = lens.iter().position(|l| *l == 512).expect("a 512-byte-memo action");
    out.notes.push(format!("{sn}: stripped memo lengths per action {lens:?}; empty at {i_empty}, 512 at {i_full}"));

    let check_resolves = |p: &Pczt| -> Value {
        match evaluate(&v2(p)) {
            (_, _, Some(r)) => json!({ "resolved_bundle_equals_original": bundle(&r, s) == &orig_bundle }),
            _ => json!({ "resolved_bundle_equals_original": false }),
        }
    };

    // ---- positives
    let mut pos = |out: &mut Out, tag: &str, p: &Pczt, covers: &str| -> Vec<u8> {
        let bytes = v2(p);
        let extra = json!({ "actions": describe(p, s), "round_trip": check_resolves(p) });
        out.push(format!("{sn}/{tag}"), s, "positive", &bytes, "Ok", Some("Ok"), covers, Value::Null, extra);
        bytes
    };
    pos(out, "full-encrypted", base, "every v2 Option field present, enc_ciphertext Encrypted (discriminant 0), as the Builder+Creator produce it");
    let p_cv = redact!(base, s, |mut r| r.redact_actions(|mut a| a.clear_cv_net()));
    pos(out, "cv_net-none", &p_cv, "Action.cv_net Option tag 0x00 on every action; resolve recomputes it from values and rcv");
    let p_cmx = redact!(base, s, |mut r| r.redact_actions(|mut a| a.clear_cmx()));
    pos(out, "cmx-none", &p_cmx, "Output.cmx Option tag 0x00 on every action; resolve recomputes it");
    let p_me = redact!(base, s, |mut r| r.redact_action(i_empty, |mut a| a.replace_enc_ciphertext_with_decrypted_memo_plaintext(nv)));
    let me_bytes = pos(out, "memo-plaintext-empty", &p_me, "EncCiphertext discriminant 1 with a zero-length MemoPlaintext (all-zero memo stripped to nothing)");
    let p_mf = redact!(base, s, |mut r| r.redact_action(i_full, |mut a| a.replace_enc_ciphertext_with_decrypted_memo_plaintext(nv)));
    let mf_bytes = pos(out, "memo-plaintext-512", &p_mf, "EncCiphertext discriminant 1 with a 512-byte MemoPlaintext whose last byte is non-zero (varint 0x80 0x04)");
    let p_mix = redact!(base, s, |mut r| r.redact_action(0, |mut a| {
        a.clear_cv_net();
        a.clear_cmx();
        a.replace_enc_ciphertext_with_decrypted_memo_plaintext(nv);
    }));
    pos(out, "mixed-compact-and-full", &p_mix, "action 0 compacted (cv_net None, cmx None, MemoPlaintext), the other actions full");
    let p_all = redact!(base, s, |mut r| r.compact_resolvable_fields());
    pos(out, "compact_resolvable_fields", &p_all, "the Redactor's own compaction applied to the whole bundle");

    // Field locations in the full encoding, first action.
    let a0 = &orig_bundle.actions()[0];
    let nf = *a0.spend().nullifier();
    let rk = *a0.spend().rk();
    let cv = a0.cv_net().expect("cv_net present");
    let epk = *a0.output().ephemeral_key();
    let nf_off = find_unique(&full, &nf);
    let rk_off = find_unique(&full, &rk);
    let cv_off = find_unique(&full, &cv);
    let epk_off = find_unique(&full, &epk);
    assert_eq!(full[nf_off - 1], 0x01);
    assert_eq!(full[rk_off - 1], 0x01);
    assert_eq!(full[cv_off - 1], 0x01);
    assert_eq!(full[epk_off + 32], 0x00, "Encrypted discriminant");

    // ---- negatives (decoder rejects)
    let mut neg = |out: &mut Out, tag: &str, bytes: Vec<u8>, expected: &str, covers: &str, mutation: Value| {
        out.push(format!("{sn}/{tag}"), s, "negative-decode", &bytes, expected, None, covers, mutation, Value::Null);
    };
    {
        let mut b = full.clone();
        b.splice(nf_off - 1..nf_off + 32, [0x00]);
        neg(out, "nullifier-tag-00", b, "Err(MissingRequiredField(",
            "Spend.nullifier encoded as None: postcard accepts it, the v2 into_logical rejects it (nullifier is always required in v2)",
            json!({"base": format!("{sn}/full-encrypted"), "offset": nf_off - 1, "replace_len": 33, "with": "00",
                   "why": "action 0 spend.nullifier Option tag 0x01 + 32 bytes replaced by tag 0x00, so the stream stays well formed"}));
        let mut b = full.clone();
        b[nf_off - 1] = 0x00;
        neg(out, "nullifier-tag-00-in-place", b, "Err(",
            "the same tag flipped in place without removing the 32 bytes: the stream desynchronises; recorded to show which error a naive flip yields",
            json!({"base": format!("{sn}/full-encrypted"), "offset": nf_off - 1, "from": "01", "to": "00",
                   "why": "in-place one-byte change of the nullifier Option tag"}));
    }
    {
        let mut b = full.clone();
        b.splice(rk_off - 1..rk_off + 32, [0x00]);
        neg(out, "rk-tag-00", b, "Err(MissingRequiredField(",
            "Spend.rk encoded as None: postcard accepts it, into_logical rejects it",
            json!({"base": format!("{sn}/full-encrypted"), "offset": rk_off - 1, "replace_len": 33, "with": "00",
                   "why": "action 0 spend.rk Option tag 0x01 + 32 bytes replaced by tag 0x00"}));
    }
    {
        let mut b = full.clone();
        b[cv_off - 1] = 0x02;
        neg(out, "option-tag-02", b, "Err(Invalid(DeserializeBadOption",
            "an Option tag other than 0x00/0x01 (here Action.cv_net) is a postcard decode error. Also a red check: one byte changed in a positive vector",
            json!({"base": format!("{sn}/full-encrypted"), "offset": cv_off - 1, "from": "01", "to": "02",
                   "why": "action 0 cv_net Option tag"}));
    }
    {
        let mut b = full.clone();
        b[epk_off + 32] = 0x02;
        neg(out, "enc_ciphertext-discriminant-2", b, "Err(Invalid(",
            "EncCiphertext variant index 2 does not exist (0 Encrypted, 1 MemoPlaintext). Also a red check",
            json!({"base": format!("{sn}/full-encrypted"), "offset": epk_off + 32, "from": "00", "to": "02",
                   "why": "the enc_ciphertext discriminant directly follows the 32-byte ephemeral_key of action 0"}));
    }

    // Memo negatives from the 512-byte MemoPlaintext vector (action i_full).
    let af = &orig_bundle.actions()[i_full];
    let epk_f = *af.output().ephemeral_key();
    let ef = find_unique(&mf_bytes, &epk_f);
    assert_eq!(mf_bytes[ef + 32], 0x01, "MemoPlaintext discriminant");
    assert_eq!(&mf_bytes[ef + 33..ef + 35], &[0x80, 0x04], "varint 512");
    let memo_start = ef + 35;
    assert_ne!(mf_bytes[memo_start + 511], 0);
    {
        let mut b = mf_bytes.clone();
        b[ef + 33] = 0x81; // varint 513 = 0x81 0x04
        b.insert(memo_start + 512, 0x01);
        neg(out, "memo-plaintext-len-513", b, "Err(Invalid(SerdeDeCustom",
            "a MemoPlaintext longer than 512 bytes (TooLong, raised through serde::de::Error::custom)",
            json!({"base": format!("{sn}/memo-plaintext-512"), "offset": ef + 33, "from": "80 04", "to": "81 04",
                   "insert": {"offset": memo_start + 512, "byte": "01"},
                   "why": "length varint 512 -> 513 and one non-zero byte appended to the memo so the length is honest"}));
    }
    {
        let mut b = mf_bytes.clone();
        b[memo_start + 511] = 0x00;
        neg(out, "memo-plaintext-trailing-00", b, "Err(Invalid(SerdeDeCustom",
            "a MemoPlaintext whose last byte is 0x00 is not stripped (NotStripped). Also a red check",
            json!({"base": format!("{sn}/memo-plaintext-512"), "offset": memo_start + 511, "from": hex::encode([mf_bytes[memo_start + 511]]), "to": "00",
                   "why": "last memo byte of action i_full"}));
    }
    let _ = me_bytes;

    // ---- role level: decode Ok, resolve rejects.
    {
        let mut b = mf_bytes.clone();
        b[ef] ^= 0x01;
        out.push(format!("{sn}/role-level-epk-mismatch"), s, "negative-role-level", &b, "Ok",
            Some("Err(InvalidEncCiphertext"),
            "ROLE-LEVEL, not decode: a MemoPlaintext action whose stored ephemeral_key differs from the one re-derived from the note. pczt::parse accepts it; resolve_fields (and every role that parses into orchard::pczt::Bundle) rejects it",
            json!({"base": format!("{sn}/memo-plaintext-512"), "offset": ef, "xor": "01",
                   "why": "first byte of ephemeral_key of the MemoPlaintext action"}), Value::Null);
    }
    {
        // Control: the same flip on an Encrypted action is not caught by resolve.
        let mut b = full.clone();
        let e0 = epk_off;
        b[e0] ^= 0x01;
        out.push(format!("{sn}/control-epk-flip-on-encrypted"), s, "control", &b, "Ok", Some("Ok"),
            "CONTROL: the same ephemeral_key flip on an Encrypted action decodes and resolves (resolve only checks epk when it re-encrypts a MemoPlaintext)",
            json!({"base": format!("{sn}/full-encrypted"), "offset": e0, "xor": "01"}), Value::Null);
    }
    {
        // Control: changing memo CONTENT is not caught: epk does not depend on the memo.
        let mut b = mf_bytes.clone();
        b[memo_start + 100] ^= 0x01;
        let (_, _, resolved) = evaluate(&b);
        let differs = resolved
            .map(|r| bundle(&r, s).actions()[i_full].output().enc_ciphertext() != orig_bundle.actions()[i_full].output().enc_ciphertext())
            .unwrap_or(false);
        out.push(format!("{sn}/control-memo-content-changed"), s, "control", &b, "Ok", Some("Ok"),
            "CONTROL: a changed memo byte (still non-zero) decodes AND resolves, to a different enc_ciphertext than the original. The ephemeral_key check does not bind the memo",
            json!({"base": format!("{sn}/memo-plaintext-512"), "offset": memo_start + 100, "xor": "01"}),
            json!({"resolved_enc_ciphertext_differs_from_original": differs}));
    }
}

fn main() {
    let mut out = Out { vectors: vec![], notes: vec![] };
    let mut round_trips = vec![];

    // V6 with both pools if the builder allows Orchard outputs at NU6.3.
    let v6_both = Spec { label: "V6/NU6.3 orchard+ironwood", params: base_net(true), height: 100, orchard: true, ironwood: true, v7: false, seed: 7, extra_memos: false };
    let (orchard_base, ironwood_base, orchard_label, ironwood_label) = match build(&v6_both) {
        Ok(p) => {
            out.notes.push("V6 at NU6.3 built with Orchard and Ironwood outputs in one PCZT".into());
            (p.clone(), p, v6_both.label, v6_both.label)
        }
        Err(e) => {
            out.notes.push(format!("V6 with Orchard outputs refused by the builder: {e}; Orchard slot built as V5 at NU6.2"));
            let o = Spec { label: "V5/NU6.2 orchard", params: base_net(false), height: 100, orchard: true, ironwood: false, v7: false, seed: 7, extra_memos: false };
            let i = Spec { label: "V6/NU6.3 ironwood", params: base_net(true), height: 100, orchard: false, ironwood: true, v7: false, seed: 8, extra_memos: false };
            (build(&o).expect("v5 orchard"), build(&i).expect("v6 ironwood"), o.label, i.label)
        }
    };
    run_slot(&mut out, &orchard_base, Slot::Orchard, orchard_label);
    run_slot(&mut out, &ironwood_base, Slot::Ironwood, ironwood_label);

    // ---- F14 gaps.
    let mut checks: Vec<Value> = vec![];
    let om = Spec { label: "V5/NU6.2 orchard, extra memos", params: base_net(false), height: 100, orchard: true, ironwood: false, v7: false, seed: 10, extra_memos: true };
    let im = Spec { label: "V6/NU6.3 ironwood, extra memos", params: base_net(true), height: 100, orchard: false, ironwood: true, v7: false, seed: 11, extra_memos: true };
    f14::memos(&mut out, &build(&om).expect("orchard memo base"), Slot::Orchard, om.label);
    f14::memos(&mut out, &build(&im).expect("ironwood memo base"), Slot::Ironwood, im.label);
    f14::bytes_cases(&mut out, &orchard_base, Slot::Orchard);
    f14::bytes_cases(&mut out, &ironwood_base, Slot::Ironwood);
    f14::api_checks(&mut checks, &orchard_base, Slot::Orchard, orchard_label);
    f14::api_checks(&mut checks, &ironwood_base, Slot::Ironwood, ironwood_label);

    // ---- round trip, v2 path (V6): compact, serialize v2, parse, resolve.
    for (base, label) in [(&orchard_base, orchard_label), (&ironwood_base, ironwood_label)] {
        let compacted = Redactor::new(base.clone()).unwrap()
            .redact_orchard_with(|mut r| r.compact_resolvable_fields())
            .redact_ironwood_with(|mut r| r.compact_resolvable_fields())
            .finish();
        let enc = v2(&compacted);
        let full = v2(base);
        let mut parsed = Pczt::parse(&enc).expect("parse compacted");
        let parsed_bundles_still_compact = parsed.orchard() != base.orchard() || parsed.ironwood() != base.ironwood();
        let res = parsed.resolve_fields().map_err(err);
        let eq_bundles = parsed.orchard() == base.orchard() && parsed.ironwood() == base.ironwood();
        let eq_v2 = v2(&parsed) == full;
        round_trips.push(json!({
            "name": format!("round-trip-v2/{label}"),
            "steps": "Redactor compact_resolvable_fields (both bundles) -> v2 serialize -> pczt::parse -> Pczt::resolve_fields",
            "compacted_v2_len": enc.len(), "full_v2_len": full.len(),
            "compacted_hex": hex::encode(&enc),
            "parse_left_fields_unresolved": parsed_bundles_still_compact,
            "resolve_fields": format!("{res:?}"),
            "resolved_bundles_equal_original": eq_bundles,
            "v2_of_resolved_equals_v2_of_original": eq_v2,
            "orchard_actions_after_compaction": describe(&compacted, Slot::Orchard),
            "ironwood_actions_after_compaction": describe(&compacted, Slot::Ironwood),
        }));
    }

    // ---- round trip, v3 path: needs a V7 PCZT.
    let v7_both = Spec { label: "V7/NU8 orchard+ironwood", params: nu8_net(), height: 12, orchard: true, ironwood: true, v7: true, seed: 9, extra_memos: false };
    let v7_iw = Spec { label: "V7/NU8 ironwood", params: nu8_net(), height: 12, orchard: false, ironwood: true, v7: true, seed: 9, extra_memos: false };
    let (p7, l7) = match build(&v7_both) {
        Ok(p) => (Some(p), v7_both.label),
        Err(e) => {
            out.notes.push(format!("V7 with Orchard outputs refused: {e}; v3 round trip uses Ironwood only"));
            match build(&v7_iw) {
                Ok(p) => (Some(p), v7_iw.label),
                Err(e) => {
                    out.notes.push(format!("V7 Ironwood build failed: {e}; no v3 round trip"));
                    (None, "")
                }
            }
        }
    };
    if let Some(p7) = p7 {
        let v2_attempt = pczt::v2::Pczt::try_from(p7.clone()).map(|_| ()).map_err(err);
        let v3_orig = p7.clone().serialize().expect("v3");
        let compacted = Redactor::new(p7.clone()).unwrap()
            .redact_orchard_with(|mut r| r.compact_resolvable_fields())
            .redact_ironwood_with(|mut r| r.compact_resolvable_fields())
            .finish();
        let v3_of_compacted = compacted.clone().serialize().map_err(err);
        let mut resolved = compacted.clone();
        let res = resolved.resolve_fields().map_err(err);
        let v3_resolved = resolved.clone().serialize().expect("v3 resolved");
        let reparsed = Pczt::parse(&v3_of_compacted.clone().unwrap_or_default()).map(|q| q.serialize().ok()).map_err(err);
        round_trips.push(json!({
            "name": format!("round-trip-v3/{l7}"),
            "steps": "Redactor compact_resolvable_fields -> Pczt::resolve_fields -> v3 serialize; compared with v3 serialize of the original",
            "v2_encoding_of_v7": format!("{v2_attempt:?}"),
            "resolve_fields": format!("{res:?}"),
            "v3_of_resolved_equals_v3_of_original": v3_resolved == v3_orig,
            "v3_of_compacted_without_explicit_resolve_equals_v3_of_original": v3_of_compacted.as_ref().map(|b| *b == v3_orig).unwrap_or(false),
            "v3_parse_then_reserialize_equals_original": matches!(&reparsed, Ok(Some(b)) if *b == v3_orig),
            "v3_len": v3_orig.len(),
            "v3_hex": hex::encode(&v3_orig),
            "compacted_actions": { "orchard": describe(&compacted, Slot::Orchard), "ironwood": describe(&compacted, Slot::Ironwood) },
        }));
        f14::v3_checks(&mut checks, &p7, l7);
    }

    let n_ok = out.vectors.iter().filter(|v| v["matches_expectation"] == json!(true)).count();
    let n_obs = out.vectors.iter().filter(|v| v["matches_expectation"].is_null()).count();
    let doc = json!({
        "generator": "v1592-gen2 (scratch), pczt =0.11.0",
        "vectors": out.vectors,
        "round_trips": round_trips,
        "api_checks": checks,
        "notes": out.notes,
        "summary": { "vectors": out.vectors.len(), "matching_expectation": n_ok, "observations": n_obs },
    });
    let path = std::env::args().nth(1).unwrap_or_else(|| "vectors.json".into());
    std::fs::write(&path, serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    println!("wrote {path}: {} vectors, {n_ok} match expectation, {n_obs} observations", doc["summary"]["vectors"]);
    for v in doc["vectors"].as_array().unwrap() {
        println!("{:<5} {:<60} decode={} resolve={}", if v["matches_expectation"] == json!(true) { "OK" } else if v["matches_expectation"].is_null() { "OBS" } else { "DIFF" },
            v["name"].as_str().unwrap(), v["actual_decode"], v["actual_resolve_fields"]);
    }
    for r in doc["round_trips"].as_array().unwrap() {
        println!("{}", serde_json::to_string(r).unwrap().chars().take(0).collect::<String>() + r["name"].as_str().unwrap());
    }
    for n in doc["notes"].as_array().unwrap() {
        println!("note: {}", n.as_str().unwrap());
    }
}
