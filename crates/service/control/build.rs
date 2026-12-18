//! Embeds WebUI build artifacts; serves no WebUI when the directory does not exist.
use std::{
    env,
    fmt::Write,
    fs,
    path::{Path, PathBuf},
};

fn collect(root: &Path, directory: &Path, files: &mut Vec<(String, PathBuf)>) {
    let Ok(entries) = fs::read_dir(directory) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(root, &path, files);
        } else if let Ok(relative) = path.strip_prefix(root) {
            let route = relative
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            files.push((format!("/{route}"), fs::canonicalize(&path).unwrap()));
        }
    }
}

fn main() {
    println!("cargo:rerun-if-env-changed=CAGE_WEBUI_DIST");
    let out = PathBuf::from(env::var("OUT_DIR").unwrap()).join("assets.rs");
    if env::var_os("CARGO_FEATURE_WEBUI").is_none() {
        fs::write(out, "pub(crate) static FILES: &[(&str, &[u8])] = &[];\n").unwrap();
        return;
    }
    let root = env::var_os("CAGE_WEBUI_DIST")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap())
                .join("../../../apps/desktop/dist-web")
        });
    println!("cargo:rerun-if-changed={}", root.display());
    let mut files = Vec::new();
    collect(&root, &root, &mut files);
    files.sort();
    if !files.iter().any(|(route, _)| route == "/index.html") {
        panic!(
            "Frontend assets must be built when the webui feature is enabled ({}/index.html not found). Run `bun --cwd apps/desktop run build:web` or set CAGE_WEBUI_DIST.",
            root.display()
        );
    }
    let mut source = String::from("pub(crate) static FILES: &[(&str, &[u8])] = &[\n");
    for (route, path) in files {
        writeln!(
            source,
            "    ({route:?}, include_bytes!({:?})),",
            path.display().to_string()
        )
        .unwrap();
    }
    source += "];\n";
    fs::write(out, source).unwrap();
}
