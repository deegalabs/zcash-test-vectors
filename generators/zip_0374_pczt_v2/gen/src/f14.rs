// SPDX-License-Identifier: MIT OR Apache-2.0
//! F14 gap cases for the zips#1592 vectors (scratch). Fixed seeds only.

use super::*;
use pczt::roles::combiner::Combiner;

/// Fallible v2 encoding, recorded as text on failure.
fn v2_try(p: &Pczt) -> Result<Vec<u8>, String> {
    pczt::v2::Pczt::try_from(p.clone()).map(|e| e.serialize()).map_err(err)
}

fn short(r: &Result<Vec<u8>, String>) -> String {
    match r {
        Ok(b) => format!("Ok({} bytes)", b.len()),
        Err(e) => e.clone(),
    }
}

/// A vector that must be rejected either by the decoder or by the restore step.
#[allow(clippy::too_many_arguments)]
fn push_reject(out: &mut Out, name: String, slot: Slot, kind: &str, bytes: &[u8], covers: &str, mutation: Value) {
    let (dec, res, _) = evaluate(bytes);
    let rejected = dec != "Ok" || res.as_deref().map(|r| r != "Ok").unwrap_or(false);
    out.vectors.push(json!({
        "name": name, "slot": slot.name(), "kind": kind, "encoding": "PCZT v2",
        "len": bytes.len(), "hex": hex::encode(bytes),
        "expected_decode": "Err( or Ok", "actual_decode": dec,
        "expected_resolve_fields": "Err( when decode is Ok", "actual_resolve_fields": res,
        "matches_expectation": rejected, "covers": covers, "mutation": mutation, "extra": Value::Null,
    }));
}

/// A vector with no expectation from the ZIP text: the result is recorded only.
fn push_observation(out: &mut Out, name: String, slot: Slot, bytes: &[u8], covers: &str, mutation: Value) {
    let (dec, res, _) = evaluate(bytes);
    out.vectors.push(json!({
        "name": name, "slot": slot.name(), "kind": "observation", "encoding": "PCZT v2",
        "len": bytes.len(), "hex": hex::encode(bytes),
        "expected_decode": Value::Null, "actual_decode": dec,
        "expected_resolve_fields": Value::Null, "actual_resolve_fields": res,
        "matches_expectation": Value::Null, "covers": covers, "mutation": mutation, "extra": Value::Null,
    }));
}

fn push_positive(out: &mut Out, name: String, s: Slot, p: &Pczt, orig: &pczt::orchard::Bundle, covers: &str) {
    let bytes = v2(p);
    let rt = match evaluate(&bytes) {
        (_, _, Some(r)) => bundle(&r, s) == orig,
        _ => false,
    };
    let extra = json!({ "actions": describe(p, s), "round_trip": { "resolved_bundle_equals_original": rt } });
    out.push(name, s, "positive", &bytes, "Ok", Some("Ok"), covers, Value::Null, extra);
}

fn stripped_lens(p: &Pczt, s: Slot, nv: NoteVersion) -> Vec<usize> {
    let dec = redact!(p, s, |mut r| r.redact_actions(|mut a| a.replace_enc_ciphertext_with_decrypted_memo_plaintext(nv)));
    bundle(&dec, s)
        .actions()
        .iter()
        .map(|a| match a.output().enc_ciphertext() {
            EncCiphertext::MemoPlaintext(m) => m.as_stripped_bytes().len(),
            _ => usize::MAX,
        })
        .collect()
}

/// Gap 1: one-byte 0xF6 memo and a short text memo, on a base built with extra outputs.
pub(crate) fn memos(out: &mut Out, base: &Pczt, s: Slot, label: &str) {
    let sn = s.name();
    let nv = note_version_for(base, s).expect("decryptable");
    let lens = stripped_lens(base, s, nv);
    out.notes.push(format!("{sn} memo base ({label}): stripped memo lengths per action {lens:?}"));
    let orig = bundle(base, s).clone();
    let i_f6 = lens.iter().position(|l| *l == 1).expect("a one-byte memo");
    let i_txt = lens.iter().position(|l| *l == MEMO_TEXT.len()).expect("a text memo");
    push_positive(out, format!("{sn}/memo-plaintext-f6"), s, &redact!(base, s, |mut r| r.redact_action(i_f6, |mut a| a.replace_enc_ciphertext_with_decrypted_memo_plaintext(nv))), &orig,
        "EncCiphertext discriminant 1 with the one-byte MemoPlaintext 0xF6 (the 'no memo' marker followed by 511 zero bytes, stripped)");
    push_positive(out, format!("{sn}/memo-plaintext-text"), s, &redact!(base, s, |mut r| r.redact_action(i_txt, |mut a| a.replace_enc_ciphertext_with_decrypted_memo_plaintext(nv))), &orig,
        "EncCiphertext discriminant 1 with a short UTF-8 text memo, stripped");
    push_positive(out, format!("{sn}/memo-base-full-encrypted"), s, base, &orig,
        "the uncompacted base of the two memo vectors above, as the Builder+Creator produce it");
}

pub(crate) const MEMO_TEXT: &[u8] = b"zip 374 vector";

/// Gaps 4, 6, 7 on the existing bases.
pub(crate) fn bytes_cases(out: &mut Out, base: &Pczt, s: Slot) {
    let sn = s.name();
    let nv = note_version_for(base, s).expect("decryptable");
    let full = v2(base);
    let orig = bundle(base, s).clone();
    let lens = stripped_lens(base, s, nv);
    let i_full = lens.iter().position(|l| *l == 512).unwrap();
    let a0 = &orig.actions()[0];

    // ---- gap 6: Option tag 2 on nullifier, rk, cmx.
    for (field, val) in [
        ("nullifier", *a0.spend().nullifier()),
        ("rk", *a0.spend().rk()),
        ("cmx", a0.output().cmx().expect("cmx present")),
    ] {
        let off = find_unique(&full, &val);
        assert_eq!(full[off - 1], 0x01, "{field} Some tag");
        let mut b = full.clone();
        b[off - 1] = 0x02;
        out.push(format!("{sn}/option-tag-02-{field}"), s, "negative-decode", &b, "Err(Invalid(DeserializeBadOption", None,
            &format!("an Option tag 0x02 on {field} of action 0 is a postcard decode error"),
            json!({"base": format!("{sn}/full-encrypted"), "offset": off - 1, "from": "01", "to": "02"}), Value::Null);
    }

    // ---- gap 7: discriminants and Encrypted length.
    let epk_off = find_unique(&full, a0.output().ephemeral_key());
    let d = epk_off + 32;
    assert_eq!(full[d], 0x00);
    let enc_len = match a0.output().enc_ciphertext() {
        EncCiphertext::Encrypted(c) => c.len(),
        _ => unreachable!(),
    };
    out.notes.push(format!("{sn}: Encrypted payload length of action 0 is {enc_len} bytes"));
    let lv = {
        // varint of enc_len, assumed two bytes (128..16383)
        assert!((128..16384).contains(&enc_len));
        [((enc_len & 0x7f) as u8) | 0x80, (enc_len >> 7) as u8]
    };
    assert_eq!(&full[d + 1..d + 3], &lv, "Encrypted length varint");
    for disc in [0x03u8, 0x7f] {
        let mut b = full.clone();
        b[d] = disc;
        out.push(format!("{sn}/enc_ciphertext-discriminant-{disc:02x}"), s, "negative-decode", &b, "Err(Invalid(", None,
            &format!("EncCiphertext variant index {disc} does not exist"),
            json!({"base": format!("{sn}/full-encrypted"), "offset": d, "from": "00", "to": format!("{disc:02x}")}), Value::Null);
    }
    {
        let mut b = full.clone();
        b.splice(d..d + 1, [0x80, 0x01]);
        out.push(format!("{sn}/enc_ciphertext-discriminant-128-two-byte"), s, "negative-decode", &b, "Err(Invalid(", None,
            "EncCiphertext discriminant written as the two-byte varint 0x80 0x01 (= 128), which names no variant",
            json!({"base": format!("{sn}/full-encrypted"), "offset": d, "replace_len": 1, "with": "80 01"}), Value::Null);
        let mut b = full.clone();
        b.splice(d..d + 1, [0x80, 0x00]);
        push_observation(out, format!("{sn}/enc_ciphertext-discriminant-0-non-canonical"), s, &b,
            "OBSERVATION: discriminant 0 written as the non-minimal two-byte varint 0x80 0x00. The v2 text does not say whether a decoder accepts it; recorded only",
            json!({"base": format!("{sn}/full-encrypted"), "offset": d, "replace_len": 1, "with": "80 00"}));
    }
    {
        let mut b = full.clone();
        let mut nl = enc_len - 1;
        b.splice(d + 1..d + 3, [((nl & 0x7f) as u8) | 0x80, (nl >> 7) as u8]);
        b.remove(d + 3 + nl); // drop the last ciphertext byte
        push_observation(out, format!("{sn}/encrypted-len-minus-1"), s, &b,
            &format!("OBSERVATION: an Encrypted payload of {nl} bytes (one short). The v2 text gives Encrypted no length; recorded only"),
            json!({"base": format!("{sn}/full-encrypted"), "offset": d + 1, "length_to": nl, "removed_byte_at": d + 3 + nl}));
        let mut b = full.clone();
        nl = enc_len + 1;
        b.splice(d + 1..d + 3, [((nl & 0x7f) as u8) | 0x80, (nl >> 7) as u8]);
        b.insert(d + 3 + enc_len, 0x00);
        push_observation(out, format!("{sn}/encrypted-len-plus-1"), s, &b,
            &format!("OBSERVATION: an Encrypted payload of {nl} bytes (one extra 0x00). The v2 text gives Encrypted no length; recorded only"),
            json!({"base": format!("{sn}/full-encrypted"), "offset": d + 1, "length_to": nl, "inserted_byte_at": d + 3 + enc_len}));
    }
    {
        // MemoPlaintext discriminant written non-minimally.
        let p_mf = redact!(base, s, |mut r| r.redact_action(i_full, |mut a| a.replace_enc_ciphertext_with_decrypted_memo_plaintext(nv)));
        let mf = v2(&p_mf);
        let ef = find_unique(&mf, orig.actions()[i_full].output().ephemeral_key()) + 32;
        assert_eq!(mf[ef], 0x01);
        let mut b = mf.clone();
        b.splice(ef..ef + 1, [0x81, 0x00]);
        push_observation(out, format!("{sn}/memo-plaintext-discriminant-1-non-canonical"), s, &b,
            "OBSERVATION: discriminant 1 written as the non-minimal varint 0x81 0x00; recorded only",
            json!({"base": format!("{sn}/memo-plaintext-512"), "offset": ef, "replace_len": 1, "with": "81 00"}));
    }

    // ---- gap 4: restore fails with an input cleared.
    let p_cv = redact!(base, s, |mut r| r.redact_actions(|mut a| a.clear_cv_net()));
    let p_cmx = redact!(base, s, |mut r| r.redact_actions(|mut a| a.clear_cmx()));
    let p_mp = redact!(base, s, |mut r| r.redact_action(i_full, |mut a| a.replace_enc_ciphertext_with_decrypted_memo_plaintext(nv)));
    type Clear = fn(&mut pczt::roles::redactor::orchard::ActionRedactor<'_>);
    let cases: [(&str, &Pczt, &str, Clear, &str); 7] = [
        ("cv_net-none", &p_cv, "rcv", |a| a.clear_rcv(), "cv_net absent and rcv cleared: cv_net cannot be recomputed"),
        ("cv_net-none", &p_cv, "spend.value", |a| a.clear_spend_value(), "cv_net absent and the spent note value cleared"),
        ("cv_net-none", &p_cv, "output.value", |a| a.clear_output_value(), "cv_net absent and the output value cleared"),
        ("cmx-none", &p_cmx, "output.recipient", |a| a.clear_output_recipient(), "cmx absent and the output recipient cleared"),
        ("cmx-none", &p_cmx, "output.value", |a| a.clear_output_value(), "cmx absent and the output value cleared"),
        ("cmx-none", &p_cmx, "output.rseed", |a| a.clear_output_rseed(), "cmx absent and the output rseed cleared"),
        ("memo-plaintext-512", &p_mp, "output.rseed", |a| a.clear_output_rseed(), "MemoPlaintext and the output rseed cleared: the ciphertext cannot be re-encrypted"),
    ];
    for (base_tag, p, field, clear, covers) in cases {
        let idx = if base_tag == "memo-plaintext-512" { i_full } else { 0 };
        let q = redact!(p, s, |mut r| r.redact_action(idx, |mut a| clear(&mut a)));
        match v2_try(&q) {
            Ok(b) => push_reject(out, format!("{sn}/restore-fails-{base_tag}-no-{field}"), s, "negative-restore", &b,
                &format!("{covers}. Decode or restore MUST fail"),
                json!({"base": format!("{sn}/{base_tag}"), "action": idx, "cleared": field, "how": "Redactor"})),
            Err(e) => out.notes.push(format!("{sn}: v2 encoding of {base_tag} with {field} cleared refused: {e}")),
        }
    }
    // Control: the same clears on the uncompacted base restore nothing and resolve.
    for (field, clear) in [("rcv", (|a: &mut pczt::roles::redactor::orchard::ActionRedactor<'_>| a.clear_rcv()) as Clear),
                           ("output.rseed", |a| a.clear_output_rseed())] {
        let q = redact!(base, s, |mut r| r.redact_action(0, |mut a| clear(&mut a)));
        let b = v2(&q);
        out.push(format!("{sn}/control-full-no-{field}"), s, "control", &b, "Ok", Some("Ok"),
            &format!("CONTROL: {field} cleared on a full action: nothing needs restoring, so decode and resolve succeed"),
            json!({"base": format!("{sn}/full-encrypted"), "action": 0, "cleared": field, "how": "Redactor"}), Value::Null);
    }
}

/// Gaps 2, 3, 5: API-level checks that produce no new byte vector.
pub(crate) fn api_checks(checks: &mut Vec<Value>, base: &Pczt, s: Slot, label: &str) {
    let sn = s.name();
    let nv = note_version_for(base, s).expect("decryptable");
    let lens = stripped_lens(base, s, nv);
    let i_full = lens.iter().position(|l| *l == 512).unwrap();
    let p_cv = redact!(base, s, |mut r| r.redact_actions(|mut a| a.clear_cv_net()));
    let p_cmx = redact!(base, s, |mut r| r.redact_actions(|mut a| a.clear_cmx()));
    let p_mp = redact!(base, s, |mut r| r.redact_action(i_full, |mut a| a.replace_enc_ciphertext_with_decrypted_memo_plaintext(nv)));
    let p_all = redact!(base, s, |mut r| r.compact_resolvable_fields());

    // gap 2: v1 serialization.
    let v1 = |p: &Pczt| pczt::v1::Pczt::try_from(p.clone()).map(|e| e.serialize().len()).map_err(err);
    checks.push(json!({
        "name": format!("v1-serialize/{sn} ({label})"),
        "full": format!("{:?}", v1(base)),
        "cv_net-none": format!("{:?}", v1(&p_cv)),
        "cmx-none": format!("{:?}", v1(&p_cmx)),
        "memo-plaintext-512": format!("{:?}", v1(&p_mp)),
        "compact_resolvable_fields": format!("{:?}", v1(&p_all)),
        "auto_serialize_of_compacted": format!("{:?}", p_all.clone().serialize_with_version().map(|(v, b)| (v, b.len())).map_err(err)),
    }));

    // gap 5: Combiner.
    let comb = |ps: Vec<Pczt>| Combiner::new(ps).combine().map_err(err);
    let eq_full = |r: &Result<Pczt, String>| r.as_ref().map(|c| bundle(c, s) == bundle(base, s) && v2_try(c).ok() == v2_try(base).ok()).unwrap_or(false);
    let parsed = |p: &Pczt| Pczt::parse(&v2(p)).expect("parse");
    let r1 = comb(vec![p_all.clone(), base.clone()]);
    let r2 = comb(vec![base.clone(), p_all.clone()]);
    let r3 = comb(vec![p_cv.clone(), base.clone()]);
    let r4 = comb(vec![p_cmx.clone(), base.clone()]);
    let r5 = comb(vec![parsed(&p_all), parsed(base)]);
    let r6 = comb(vec![p_cv.clone(), p_cmx.clone()]);
    let r7 = comb(vec![p_mp.clone(), base.clone()]);
    let r8 = comb(vec![p_mp.clone(), p_mp.clone()]);
    let mut resolved = p_all.clone();
    resolved.resolve_fields().expect("resolve compacted");
    let r9 = comb(vec![resolved, base.clone()]);
    let compacted_kinds = describe(&p_all, s);
    let st = |r: &Result<Pczt, String>| match r { Ok(_) => "Ok".to_string(), Err(e) => e.clone() };
    checks.push(json!({
        "name": format!("combiner/{sn} ({label})"),
        "compacted+full": { "result": st(&r1), "equals_full": eq_full(&r1) },
        "full+compacted": { "result": st(&r2), "equals_full": eq_full(&r2) },
        "cv_net-none+full": { "result": st(&r3), "equals_full": eq_full(&r3) },
        "cmx-none+full": { "result": st(&r4), "equals_full": eq_full(&r4) },
        "parsed(compacted)+parsed(full)": { "result": st(&r5), "equals_full": eq_full(&r5) },
        "cv_net-none+cmx-none": { "result": st(&r6), "equals_full": eq_full(&r6),
            "combined_actions": r6.as_ref().map(|c| describe(c, s)).unwrap_or(Value::Null) },
        "memo-plaintext+encrypted (same action)": { "result": st(&r7) },
        "memo-plaintext+memo-plaintext (control)": { "result": st(&r8) },
        "resolve_fields(compacted)+full": { "result": st(&r9), "equals_full": eq_full(&r9) },
        "compacted_actions": compacted_kinds,
    }));
}

/// Gap 3: v3 serialization when a field cannot be restored.
pub(crate) fn v3_checks(checks: &mut Vec<Value>, p7: &Pczt, label: &str) {
    let s = if p7.orchard().actions().is_empty() { Slot::Ironwood } else { Slot::Orchard };
    let compacted = redact!(p7, s, |mut r| r.compact_resolvable_fields());
    let v3 = |p: &Pczt| p.clone().serialize_with_version().map(|(v, b)| format!("{v:?} {} bytes", b.len())).map_err(err);
    let mut out = serde_json::Map::new();
    out.insert("name".into(), json!(format!("v3-serialize/{} ({label})", s.name())));
    out.insert("compacted".into(), json!(format!("{:?}", v3(&compacted))));
    type Clear = fn(&mut pczt::roles::redactor::orchard::ActionRedactor<'_>);
    let cases: [(&str, Clear); 4] = [
        ("rcv", |a| a.clear_rcv()),
        ("output.value", |a| a.clear_output_value()),
        ("output.recipient", |a| a.clear_output_recipient()),
        ("output.rseed", |a| a.clear_output_rseed()),
    ];
    for (field, clear) in cases {
        let q = redact!(compacted, s, |mut r| r.redact_action(0, |mut a| clear(&mut a)));
        out.insert(format!("compacted, action 0 no {field}"), json!(format!("{:?}", v3(&q))));
        let c = redact!(p7, s, |mut r| r.redact_action(0, |mut a| clear(&mut a)));
        out.insert(format!("control: full, action 0 no {field}"), json!(format!("{:?}", v3(&c))));
    }
    checks.push(Value::Object(out));
    let _ = short;
}
