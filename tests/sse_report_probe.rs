//! SSE 报告复刻探针（实验）：
//! 1. 读 Duo 内存刮出的 HealthCheckData（posture_payload.json）
//! 2. 注入 trigger 的 txid + reporting_identifiers（ Duo 反编译确认的归因字段）
//! 3. tpm_sign（= SignAsSSEComputer：LoadKey + SignData，double-SHA256）
//! 4. POST {"secure_payload": {...}} 到 trigger.reportUrl
//!
//! 用法: cargo test --test sse_report_probe -- --nocapture [txid] [reportUrl]
//! 缺省参数时用最近一次 mem_poll2 捕获的 trigger。
use open_cisco_zta::crypto::tpm_sign::tpm_sign;

const PRIV: &str = r"C:\ProgramData\Duo\Keys\privatekey-zo-1000000028d817dd-8431660";
const PUB: &str = r"C:\ProgramData\Duo\Keys\publickey-zo-1000000028d817dd-8431660";
const PAYLOAD: &str = r"C:\Users\Administrator\AppData\Roaming\open-cisco-zta\posture_payload.json";

struct Trig {
    txid: String,
    url: String,
}

#[test]
fn probe_sse_report() {
    // 命令行传入优先：cargo test -- -- txid url
    let args: Vec<String> = std::env::args().collect();
    // args: [bin, --nocapture, txid?, url?] 或 [bin, txid?, url?]
    let pos: Vec<&String> = args
        .iter()
        .filter(|a| !a.starts_with('-') && !a.starts_with("C:") && !a.starts_with("target"))
        .collect();

    // Env vars take priority (avoids libtest consuming positional args as filters).
    let env_tx = std::env::var("ZTA_PROBE_TXID").ok();
    let env_url = std::env::var("ZTA_PROBE_URL").ok();
    let trig = if let (Some(tx), Some(url)) = (env_tx.filter(|s| !s.is_empty()), env_url.filter(|s| !s.is_empty())) {
        Trig { txid: tx, url }
    } else if pos.len() >= 2 {
        Trig { txid: pos[0].clone(), url: pos[1].clone() }
    } else {
        // 从 mem_poll2_out.txt 取最新 trigger（文件中出现顺序即时间序）
        let data = std::fs::read(r"C:\tmp\mitm\mem_poll2_out.txt").unwrap();
        let s = String::from_utf8_lossy(&data);
        let mut last: Option<(String, String)> = None;
        for part in s.split("{\"requestId\"") {
            if let Some(ti) = part.find("\"txid\":\"") {
                let rest = &part[ti + 8..];
                if let Some(te) = rest.find('"') {
                    let tx = rest[..te].to_string();
                    let mut url = "https://sseposture-routing-commercial.k8s.5c10.org/v1/dha/8431660/update".to_string();
                    if let Some(ui) = part.find("\"reportUrl\":\"") {
                        let u = &part[ui + 13..];
                        if let Some(ue) = u.find('"') {
                            url = u[..ue].replace("\\/", "/");
                        }
                    }
                    last = Some((tx, url));
                }
            }
        }
        let (tx, url) = last.expect("no trigger found in mem_poll2_out.txt");
        Trig { txid: tx, url }
    };
    println!("trigger txid={} url={}", trig.txid, trig.url);

    // 1. 注入归因字段
    let mut payload: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(PAYLOAD).unwrap()).unwrap();
    let obj = payload.as_object_mut().unwrap();
    obj.insert("txid".into(), trig.txid.as_str().into());
    obj.insert(
        "reporting_identifiers".into(),
        serde_json::json!({
            "org_id": 8431660,
            "user_id": 1441651178,
            "duo_device_id": "c14b1bea9e5e456491556049ddb7c036",
            "ztna_device_id": "1000000028d817dd"
        }),
    );
    let body_json = serde_json::to_string(&payload).unwrap();
    let body_bytes = body_json.as_bytes();

    // 2. 签名（= DuoCryptoService SignAsSSEComputer）
    let priv_blob = std::fs::read(PRIV).unwrap();
    let pub_blob = std::fs::read(PUB).unwrap();
    let sig = tpm_sign(&priv_blob, &pub_blob, body_bytes).expect("tpm sign");
    let sig_b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &sig);
    let payload_b64 =
        base64::Engine::encode(&base64::engine::general_purpose::STANDARD, body_bytes);

    // 3. 组装 secure_payload
    let wire = serde_json::json!({
        "secure_payload": {
            "base64_payload_data": payload_b64,
            "signatures": {
                "device_signature": sig_b64,
                "registration_signature": serde_json::Value::Null
            }
        }
    });

    // 4. POST
    let rt = tokio::runtime::Runtime::new().unwrap();
    let status = rt.block_on(async {
        let client = reqwest::Client::new();
        let resp = client
            .post(trig.url.as_str())
            .json(&wire)
            .timeout(std::time::Duration::from_secs(30))
            .send()
            .await
            .expect("post");
        let st = resp.status();
        let body = resp.text().await.unwrap_or_default();
        println!("POST {} -> {}", trig.url, st);
        println!("body: {}", body);
        st
    });
    assert!(status.is_success(), "server rejected: {}", status);
}
