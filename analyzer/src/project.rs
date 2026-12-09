//! Locate Rust crates in a cloned repository. Reads manifests only — never builds or runs code.
use crate::model::CrateInfo;
use anyhow::Result;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

const SKIP_DIRS: [&str; 7] = ["target", "node_modules", ".git", ".anchor", "dist", "build", "test-ledger"];

fn skipped(entry: &walkdir::DirEntry) -> bool {
    entry
        .file_name()
        .to_str()
        .map(|n| SKIP_DIRS.contains(&n))
        .unwrap_or(false)
}

pub struct Project {
    pub root: PathBuf,
    pub is_anchor_workspace: bool,
    pub crates: Vec<CrateInfo>,
}

pub fn discover(root: &Path) -> Result<Project> {
    let root = root.canonicalize()?;
    let mut crates = Vec::new();

    for entry in WalkDir::new(&root)
        .max_depth(8)
        .into_iter()
        .filter_entry(|e| !skipped(e))
        .filter_map(|e| e.ok())
    {
        if entry.file_name() != "Cargo.toml" {
            continue;
        }
        let manifest = entry.path();
        let text = match std::fs::read_to_string(manifest) {
            Ok(t) => t,
            Err(_) => continue,
        };
        let doc: toml::Value = match text.parse() {
            Ok(d) => d,
            Err(_) => continue,
        };
        // Workspace-only manifests have no [package]; they declare members, not code.
        let Some(name) = doc.get("package").and_then(|p| p.get("name")).and_then(|n| n.as_str()) else {
            continue;
        };
        let src_dir = manifest.parent().unwrap().join("src");
        if !src_dir.is_dir() {
            continue;
        }
        let is_anchor = doc
            .get("dependencies")
            .and_then(|d| d.as_table())
            .map(|t| t.keys().any(|k| k == "anchor-lang"))
            .unwrap_or(false);
        crates.push(CrateInfo {
            name: name.to_string(),
            manifest: rel(&root, manifest),
            src_dir: rel(&root, &src_dir),
            is_anchor,
        });
    }

    crates.sort_by(|a, b| b.is_anchor.cmp(&a.is_anchor).then(a.name.cmp(&b.name)));
    Ok(Project {
        is_anchor_workspace: root.join("Anchor.toml").is_file(),
        crates,
        root,
    })
}

/// Every path in the output is repo-relative, so findings stay valid after the clone is deleted.
pub fn rel(root: &Path, p: &Path) -> String {
    p.strip_prefix(root).unwrap_or(p).to_string_lossy().replace('\\', "/")
}

pub fn rust_files(root: &Path, src_dir: &str) -> Vec<PathBuf> {
    WalkDir::new(root.join(src_dir))
        .into_iter()
        .filter_entry(|e| !skipped(e))
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file() && e.path().extension().is_some_and(|x| x == "rs"))
        .map(|e| e.into_path())
        .collect()
}
