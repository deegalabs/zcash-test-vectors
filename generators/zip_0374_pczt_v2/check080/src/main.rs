// SPDX-License-Identifier: MIT OR Apache-2.0
//! Parse every v1592-gen2 vector with pczt =0.8.0 and record what it does.
use pczt::Pczt;
use serde_json::{json, Value};

fn run(hex_s: &str) -> Value {
    let bytes = hex::decode(hex_s).expect("hex");
    match Pczt::parse(&bytes) {
        Err(e) => json!({ "decode": format!("Err({e:?})") }),
        Ok(p) => {
            let mut r = p.clone();
            let res = match r.resolve_fields() { Ok(()) => "Ok".to_string(), Err(e) => format!("Err({e:?})") };
            let reser = match p.serialize() {
                Ok(b) => json!({ "result": "Ok", "equals_input": b == bytes }),
                Err(e) => json!({ "result": format!("Err({e:?})") }),
            };
            json!({ "decode": "Ok", "resolve_fields": res, "serialize": reser })
        }
    }
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let d: Value = serde_json::from_slice(&std::fs::read(&a[1]).unwrap()).unwrap();
    let mut out = vec![];
    for v in d["vectors"].as_array().unwrap() {
        let r = run(v["hex"].as_str().unwrap());
        let mut e = json!({ "name": v["name"], "kind": v["kind"],
            "pczt_0_11_0": { "decode": v["actual_decode"], "resolve_fields": v["actual_resolve_fields"] },
            "pczt_0_8_0": r });
        let d011 = v["actual_decode"].as_str().unwrap_or("") == "Ok";
        let d080 = e["pczt_0_8_0"]["decode"] == json!("Ok");
        e["decode_agrees"] = json!(d011 == d080);
        out.push(e);
    }
    for t in d["round_trips"].as_array().unwrap() {
        for k in ["compacted_hex", "v3_hex"] {
            if let Some(h) = t[k].as_str() {
                out.push(json!({ "name": format!("{}:{}", t["name"].as_str().unwrap(), k), "pczt_0_8_0": run(h) }));
            }
        }
    }
    let agree = out.iter().filter(|e| e["decode_agrees"] == json!(true)).count();
    let disagree: Vec<&Value> = out.iter().filter(|e| e["decode_agrees"] == json!(false)).map(|e| &e["name"]).collect();
    let doc = json!({ "checker": "v1592-check080, pczt =0.8.0", "results": out,
        "summary": { "vectors_decode_agree": agree, "vectors_decode_disagree": disagree } });
    std::fs::write(&a[2], serde_json::to_string_pretty(&doc).unwrap()).unwrap();
    println!("{}", serde_json::to_string_pretty(&doc["summary"]).unwrap());
}
