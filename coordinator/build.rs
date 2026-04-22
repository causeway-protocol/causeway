//! Compile the FROST-BTC gRPC proto for client-side use.
//!
//! Coordinator only needs the generated *client* types — it never
//! serves the OperatorSigning service, only calls into it. We share
//! the proto file with the operator crate.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let frost_proto = "../crypto/frost-btc/proto/frost_btc.proto";
    let ecdsa_proto = "../crypto/frost-btc/proto/operator_ecdsa.proto";
    let frost_proto_dir = "../crypto/frost-btc/proto";
    println!("cargo:rerun-if-changed={frost_proto}");
    println!("cargo:rerun-if-changed={ecdsa_proto}");
    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&[frost_proto, ecdsa_proto], &[frost_proto_dir])?;

    let control_proto = "proto/coordinator_control.proto";
    let control_proto_dir = "proto";
    println!("cargo:rerun-if-changed={control_proto}");
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_protos(&[control_proto], &[control_proto_dir])?;
    Ok(())
}
