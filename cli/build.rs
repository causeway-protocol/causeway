//! Compile protos used by the cli's gRPC clients.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Coordinator control plane.
    let coord_proto = "../coordinator/proto/coordinator_control.proto";
    let coord_dir = "../coordinator/proto";
    println!("cargo:rerun-if-changed={coord_proto}");
    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&[coord_proto], &[coord_dir])?;

    // lightwalletd (Zcash light wallet protocol).
    let lwd_dir = "proto/lwd";
    let lwd_protos = ["proto/lwd/service.proto", "proto/lwd/compact_formats.proto"];
    for p in &lwd_protos {
        println!("cargo:rerun-if-changed={p}");
    }
    tonic_build::configure()
        .build_server(false)
        .build_client(true)
        .compile_protos(&lwd_protos, &[lwd_dir])?;

    Ok(())
}
