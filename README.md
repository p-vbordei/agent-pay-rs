# agent-pay (Rust)

> L402 (HTTP 402 + Lightning) with DID-signed invoices for agent-to-agent payments.
> Rust port of [`@p-vbordei/agent-pay`](https://github.com/p-vbordei/agent-pay).

[![CI](https://github.com/p-vbordei/agent-pay-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/p-vbordei/agent-pay-rs/actions/workflows/ci.yml)
[![Spec v1.0](https://img.shields.io/badge/spec-v1.0-blue)](./SPEC.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](./LICENSE)

Same SPEC, same conformance vectors as the TypeScript reference. The same C1-missing, C1-bad-sig, C2, C3, C4 scenarios pass here.

## Install

```toml
[dependencies]
agent-pay = "0.1"
```

## Quickstart

```rust
use std::collections::HashMap;
use std::sync::Arc;
use agent_pay::{
    did_key_from_public_key, fetch_with_l402, generate_key_pair, FetchOptions,
    FetchResponse, InnerHandler, LightningNode, MemoryLedger, MemoryNode, Paywall,
    PaywallOptions, PaywallResponse,
};

#[tokio::main]
async fn main() {
    let kp = generate_key_pair();
    let did = did_key_from_public_key(&kp.public_key).unwrap();
    let ledger = MemoryLedger::new();
    let server: Arc<dyn LightningNode> = Arc::new(MemoryNode::new(ledger.clone(), "server"));
    let client: Arc<dyn LightningNode> = Arc::new(MemoryNode::new(ledger.clone(), "client"));

    let opts = PaywallOptions::new(
        did.clone(), kp.private_key, 1000, "/report",
        server, b"thirty-two-byte-test-secret-pad!".to_vec(),
    );
    let paywall = Arc::new(Paywall::new(opts));

    let handler: InnerHandler = Arc::new(|_p, _h| Box::pin(async move {
        Ok(PaywallResponse {
            status: 200,
            json: Some(serde_json::json!({ "insight": "paid content" })),
            ..Default::default()
        })
    }));

    let pay = paywall.clone();
    let fetch: agent_pay::FetchFn = Arc::new(move |url, headers| {
        let pay = pay.clone();
        let handler = handler.clone();
        Box::pin(async move {
            let path = url.split_once("://").and_then(|(_, x)| x.split_once('/')).map(|(_, p)| format!("/{p}")).unwrap_or(url.clone());
            let resp = pay.process_request(&path, headers, Some(handler)).await?;
            Ok(FetchResponse {
                status: resp.status,
                headers: resp.headers,
                body: resp.body,
                json: resp.json,
            })
        })
    });

    let mut fopts = FetchOptions::new(client, 5000, fetch);
    fopts.expected_did = Some(did);
    let res = fetch_with_l402("http://x/report", fopts).await.unwrap();
    println!("{:?}", res.json);
}
```

## Conformance

```bash
cargo test
```

The conformance vectors (`vectors/c1-*.json`, `c2-*.json`, `c3-*.json`, `c4-*.json`) are byte-identical to the TS reference's `conformance/vectors/`.

## Implementation parity

| TS file | Rust module |
| --- | --- |
| `src/bolt11.ts` | `agent_pay::bolt11` |
| `src/client.ts` | `agent_pay::client` |
| `src/envelope.ts` | `agent_pay::envelope` |
| `src/jcs.ts` | `agent_pay::jcs` |
| `src/jws.ts` | `agent_pay::jws` |
| `src/keys.ts` | `agent_pay::keys` |
| `src/lightning.ts` | `agent_pay::lightning` |
| `src/lnd-rest.ts` | `agent_pay::lnd_rest` |
| `src/memory-node.ts` | `agent_pay::memory_node` |
| `src/replay.ts` | `agent_pay::replay` |
| `src/server.ts` | `agent_pay::server` |
| `src/token.ts` | `agent_pay::token` |

## License

Apache 2.0 - see [LICENSE](./LICENSE).
