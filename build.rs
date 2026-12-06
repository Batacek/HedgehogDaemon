use std::env;
use std::fs;
use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let out_dir = PathBuf::from(env::var("OUT_DIR")?);

    // Use a vendored protoc binary unless the environment already provides one,
    // so the project builds out of the box on Windows/macOS/Linux without a
    // system-wide protobuf-compiler installation.
    if env::var_os("PROTOC").is_none()
        && let Ok(protoc) = protoc_bin_vendored::protoc_bin_path()
    {
        // Safe: the build script runs single-threaded at this point.
        unsafe {
            env::set_var("PROTOC", protoc);
        }
    }

    tonic_prost_build::configure()
        .out_dir("src/grpc")
        // Emit the encoded descriptor set so the server can expose gRPC reflection.
        .file_descriptor_set_path(out_dir.join("hedgehog_descriptor.bin"))
        .compile_protos(&["proto/hedgehog.proto"], &["proto"])?;

    // Ensure the hedgehog directory exists and create mod.rs
    fs::create_dir_all("src/grpc/hedgehog")?;
    // Generated code is not ours to lint; `ErrorCode` alone already trips
    // `clippy::enum_variant_names` because every variant starts with `Error`.
    fs::write(
        "src/grpc/hedgehog/mod.rs",
        "#[path = \"../hedgehog.v1.rs\"]
#[allow(clippy::all)]
pub mod v1;
",
    )?;

    println!("cargo:rerun-if-changed=proto/hedgehog.proto");
    println!("cargo:rerun-if-changed=proto");
    println!("cargo:rerun-if-changed=src/grpc/hedgehog/mod.rs");
    Ok(())
}
