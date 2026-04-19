//! Compile the coordinator-control proto for client-side use.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let proto = "../coordinator/proto/coordinator_control.proto";
    let proto_dir = "../coordinator/proto";
    println!("cargo:rerun-if-changed={proto}");
    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&[proto], &[proto_dir])?;
    Ok(())
}
