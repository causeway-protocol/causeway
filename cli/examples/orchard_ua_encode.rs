// Throwaway helper: encode a raw 43-byte Orchard payment address as a
// canonical Unified Address `uregtest1...` / `utest1...` / `u1...` for
// regtest / testnet / mainnet, suitable for zcashd's `z_sendmany`
// recipient field.
//
// Usage:
//   cargo run --example orchard_ua_encode -- <raw43_hex> <regtest|testnet|mainnet>

fn main() {
    let mut args = std::env::args().skip(1);
    let raw_hex = args.next().expect("usage: <raw43_hex> <network>");
    let network = args.next().unwrap_or_else(|| "regtest".to_string());

    let raw = hex::decode(&raw_hex).expect("decode hex");
    if raw.len() != 43 {
        panic!("raw must be 43 bytes (got {})", raw.len());
    }
    let mut raw43 = [0u8; 43];
    raw43.copy_from_slice(&raw);

    use zcash_address::unified::{Address as UA, Encoding, Receiver};
    use zcash_protocol::consensus::NetworkType;

    let net = match network.as_str() {
        "mainnet" => NetworkType::Main,
        "testnet" => NetworkType::Test,
        "regtest" => NetworkType::Regtest,
        other => panic!("unknown network: {other}"),
    };
    let ua = UA::try_from_items(vec![Receiver::Orchard(raw43)]).expect("UA from items");
    let encoded = ua.encode(&net);
    println!("{encoded}");
}
