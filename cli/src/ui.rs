//! Pretty-printing helpers for the demo CLI output.
//!
//! The screenshots are the marketing surface — these helpers keep the
//! output predictable, monospace-aligned, and dense with the IDs that
//! prove the demo actually fired.

/// ANSI colour helpers. Wrapped behind a check for `NO_COLOR` so the
/// output stays clean when piped or screenshotted on a non-color
/// terminal.
fn use_color() -> bool {
    std::env::var_os("NO_COLOR").is_none()
}

pub fn bold(s: &str) -> String {
    if use_color() {
        format!("\x1b[1m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn green(s: &str) -> String {
    if use_color() {
        format!("\x1b[32m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn red(s: &str) -> String {
    if use_color() {
        format!("\x1b[31m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn yellow(s: &str) -> String {
    if use_color() {
        format!("\x1b[33m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn cyan(s: &str) -> String {
    if use_color() {
        format!("\x1b[36m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn dim(s: &str) -> String {
    if use_color() {
        format!("\x1b[2m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn banner(title: &str) {
    let bar = "─".repeat(72);
    println!();
    println!("{}", dim(&bar));
    println!("  {}", bold(title));
    println!("{}", dim(&bar));
}

pub fn step(label: &str, value: &str) {
    // 22-char label column accommodates the longest demo labels
    // ("BIP-341 sighash:") without truncating. Note that `dim()`
    // wraps the label in ANSI escapes, so the visible-width padding
    // is what matters; we right-pad the raw label first.
    let padded = format!("{:<22}", label);
    println!("  {} {}", dim(&padded), value);
}

pub fn ok(line: &str) {
    println!("  {} {}", green("✓"), line);
}

pub fn fail(line: &str) {
    println!("  {} {}", red("✗"), line);
}

pub fn warn(line: &str) {
    println!("  {} {}", yellow("⚠"), line);
}

pub fn solana_tx_link(signature: &str, rpc_url: &str) -> String {
    // Solana Explorer can target any RPC via `?cluster=custom&customUrl=`.
    // The local validator URL is what we use during the demo.
    let custom = urlencode(rpc_url);
    format!(
        "https://explorer.solana.com/tx/{}?cluster=custom&customUrl={}",
        signature, custom
    )
}

pub fn btc_tx_link(txid: &str, network: &str) -> String {
    match network {
        "testnet4" => format!("https://mempool.space/testnet4/tx/{}", txid),
        "testnet" => format!("https://mempool.space/testnet/tx/{}", txid),
        "signet" => format!("https://mempool.space/signet/tx/{}", txid),
        "mainnet" => format!("https://mempool.space/tx/{}", txid),
        _ => format!("(no explorer for network {network}) txid: {txid}"),
    }
}

/// Format an ETH explorer URL for a tx hash. Anvil has no public
/// explorer — we emit an `eth_getTransactionByHash` curl recipe so the
/// demo viewer can still inspect the broadcast tx locally.
pub fn eth_tx_link(tx_hash_hex: &str, eth_rpc_url: &str) -> String {
    if eth_rpc_url.contains("sepolia.base") {
        return format!("https://sepolia.basescan.org/tx/{}", tx_hash_hex);
    }
    if eth_rpc_url.contains("mainnet.base") || eth_rpc_url.contains("base.org") {
        return format!("https://basescan.org/tx/{}", tx_hash_hex);
    }
    if eth_rpc_url.contains("sepolia") {
        return format!("https://sepolia.etherscan.io/tx/{}", tx_hash_hex);
    }
    if eth_rpc_url.contains("mainnet") || eth_rpc_url.contains("eth.llamarpc") {
        return format!("https://etherscan.io/tx/{}", tx_hash_hex);
    }
    // Local anvil: provide a copy-pasteable curl rather than a dead link.
    format!(
        "curl -s -X POST {} -H 'content-type: application/json' --data '{{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"eth_getTransactionByHash\",\"params\":[\"{}\"]}}'",
        eth_rpc_url, tx_hash_hex
    )
}

/// Format a Zcash explorer URL for a tx hash.
pub fn zec_tx_link(tx_hash_hex: &str, network: &str) -> String {
    match network {
        "testnet" => format!("https://blockexplorer.one/zcash/testnet/tx/{}", tx_hash_hex),
        "mainnet" => format!("https://blockexplorer.one/zcash/mainnet/tx/{}", tx_hash_hex),
        other => format!("(network {other}) txid: {tx_hash_hex}"),
    }
}

/// Format a Zcash explorer URL for a transparent address.
pub fn zec_address_link(t_address: &str, network: &str) -> String {
    match network {
        "testnet" => format!(
            "https://blockexplorer.one/zcash/testnet/address/{}",
            t_address
        ),
        "mainnet" => format!(
            "https://blockexplorer.one/zcash/mainnet/address/{}",
            t_address
        ),
        other => format!("(network {other}) {}", t_address),
    }
}

/// Format a Sapling shielded explorer URL. Sapling spends share the
/// same v5 txid as transparent ones; explorers index them under
/// `/tx/<txid>` regardless of the shielded vs transparent split.
pub fn sapling_tx_link(tx_hash_hex: &str, network: &str) -> String {
    zec_tx_link(tx_hash_hex, network)
}

/// Format an Orchard shielded explorer URL. Same as Sapling.
pub fn orchard_tx_link(tx_hash_hex: &str, network: &str) -> String {
    zec_tx_link(tx_hash_hex, network)
}

/// Format an ETH address explorer URL.
pub fn eth_address_link(address_eip55: &str, eth_rpc_url: &str) -> String {
    if eth_rpc_url.contains("sepolia") {
        return format!("https://sepolia.etherscan.io/address/{}", address_eip55);
    }
    if eth_rpc_url.contains("mainnet") || eth_rpc_url.contains("eth.llamarpc") {
        return format!("https://etherscan.io/address/{}", address_eip55);
    }
    format!("(local anvil) {}", address_eip55)
}

fn urlencode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            'a'..='z' | 'A'..='Z' | '0'..='9' | '-' | '_' | '.' | '~' => out.push(c),
            _ => {
                let mut buf = [0u8; 4];
                let bytes = c.encode_utf8(&mut buf).as_bytes().to_vec();
                for b in bytes {
                    out.push_str(&format!("%{:02X}", b));
                }
            }
        }
    }
    out
}
