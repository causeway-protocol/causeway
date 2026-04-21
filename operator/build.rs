//! Compile the FROST-BTC gRPC proto into Rust at build time.
//!
//! The proto lives in the sibling `crypto/frost-btc/proto/` directory so
//! both the operator and (eventually) the coordinator share the same
//! wire definitions. We re-emit a `cargo:rerun-if-changed` so dirty-tree
//! edits trigger a rebuild.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let frost_proto = "../crypto/frost-btc/proto/frost_btc.proto";
    let ecdsa_proto = "../crypto/frost-btc/proto/operator_ecdsa.proto";
    let proto_dir = "../crypto/frost-btc/proto";
    println!("cargo:rerun-if-changed={frost_proto}");
    println!("cargo:rerun-if-changed={ecdsa_proto}");
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&[frost_proto, ecdsa_proto], &[proto_dir])?;
    Ok(())
}
