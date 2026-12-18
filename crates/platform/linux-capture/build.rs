use std::{env, path::PathBuf, process::Command};

fn main() {
    println!("cargo:rerun-if-changed=bpf/intercept.bpf.c");
    println!("cargo:rerun-if-changed=bpf/shared.h");
    println!("cargo:rerun-if-changed=bpf/selection.h");
    println!("cargo:rerun-if-changed=bpf/packet.h");
    println!("cargo:rerun-if-changed=bpf/source_mac.bpf.c");
    println!("cargo:rerun-if-changed=bpf/identity.bpf.c");
    println!("cargo:rerun-if-changed=bpf/egress.bpf.c");
    println!("cargo:rerun-if-env-changed=BPF_CLANG");
    println!("cargo:rerun-if-env-changed=BPF_INCLUDE");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        return;
    }
    let output_dir = PathBuf::from(env::var_os("OUT_DIR").unwrap());
    let target = if env::var("CARGO_CFG_TARGET_ENDIAN").unwrap() == "little" {
        "bpfel"
    } else {
        "bpfeb"
    };
    let multiarch = Command::new("cc")
        .arg("-print-multiarch")
        .output()
        .ok()
        .filter(|result| result.status.success())
        .map(|result| {
            format!(
                "/usr/include/{}",
                String::from_utf8_lossy(&result.stdout).trim()
            )
        })
        .filter(|directory| PathBuf::from(directory).is_dir());
    // Compile separately so the helper path has zero dependency on the compat path's kfunc and socket BTF fields.
    for (source, name, compat) in [
        ("bpf/intercept.bpf.c", "intercept.bpf.o", false),
        ("bpf/intercept.bpf.c", "intercept-compat.bpf.o", true),
        ("bpf/source_mac.bpf.c", "source_mac.bpf.o", false),
    ] {
        let mut command = Command::new(env::var_os("BPF_CLANG").unwrap_or_else(|| "clang".into()));
        command.args([
            "-target",
            target,
            "-O2",
            "-g",
            "-Wall",
            "-Werror",
            "-c",
            source,
            "-o",
        ]);
        command.arg(output_dir.join(name));
        if compat {
            command.arg("-DCAGE_NETNS_COMPAT");
        }
        if let Some(include) = env::var_os("BPF_INCLUDE") {
            command.arg("-I").arg(include);
        }
        // Linux UAPI asm/types.h is typically installed under the host's multiarch include directory.
        if let Some(directory) = &multiarch {
            command.arg("-I").arg(directory);
        }
        let status = command
            .status()
            .expect("failed to run BPF compiler; install clang and libbpf development headers");
        assert!(status.success(), "eBPF compilation failed: {name}");
    }
}
