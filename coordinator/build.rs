//! Compile the FROST-BTC gRPC proto for client-side use.
//!
//! Coordinator only needs the generated *client* types — it never
//! serves the OperatorSigning service, only calls into it. We share
//! the proto file with the operator crate.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "../crypto/frost-btc/proto/frost_btc.proto";
    let proto_dir = "../crypto/frost-btc/proto";
    println!("cargo:rerun-if-changed={proto}");
    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&[proto], &[proto_dir])?;
    Ok(())
}
