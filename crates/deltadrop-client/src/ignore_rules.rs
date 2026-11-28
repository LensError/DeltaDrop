use std::path::Path;

use ignore::gitignore::{Gitignore, GitignoreBuilder};

// Internal safety patterns so DeltaDrop never syncs temp staging files, git lockfiles, or conflict backups.
const INTERNAL_SAFETY_PATTERNS: &[&str] = &[
    ".deltadrop-tmp*",
    "*.deltadrop-tmp*",
    "*.sync-conflict-*",
    ".deltadropignore",
    ".deltadropignore.tmp",
    ".deltadrop-share",
    ".deltadrop-baseline.json",
    ".deltadrop-baseline.json.tmp*",
    ".git/index.lock",
    ".git/**/*.lock",
];

pub struct IgnorePreset {
    pub name: &'static str,
    pub patterns: &'static [&'static str],
}

pub const IGNORE_PRESETS: &[IgnorePreset] = &[
    IgnorePreset {
        name: "Unity",
        patterns: &[
            "Library/",
            "Temp/",
            "Obj/",
            "Build/",
            "Builds/",
            "Logs/",
            "UserSettings/",
            "MemoryCaptures/",
            "*.csproj",
            "*.sln",
            "*.pidb",
            "*.booproj",
            "*.svd",
            "*.pdb",
            "*.mdb",
            "*.opendb",
            "*.VC.db",
        ],
    },
    IgnorePreset {
        name: "Rust",
        patterns: &["target/", "**/*.rs.bk"],
    },
    IgnorePreset {
        name: "Node / Web",
        patterns: &[
            "node_modules/",
            ".next/",
            ".nuxt/",
            "dist/",
            "build/",
            ".cache/",
            ".turbo/",
        ],
    },
    IgnorePreset {
        name: "Python",
        patterns: &[
            "__pycache__/",
            ".venv/",
            "venv/",
            "*.pyc",
            ".pytest_cache/",
            ".mypy_cache/",
        ],
    },
    IgnorePreset {
        name: ".NET / C#",
        patterns: &["bin/", "obj/", "*.user", "*.suo"],
    },
    IgnorePreset {
        name: "C / C++ / IDE",
        patterns: &[
            "build/",
            "cmake-build-*/",
            ".vs/",
            ".idea/",
            ".vscode/*.log",
            "*.o",
            "*.obj",
            "*.exe",
        ],
    },
    IgnorePreset {
        name: "OS Junk",
        patterns: &[".DS_Store", "Thumbs.db", "desktop.ini"],
    },
    IgnorePreset {
        name: "Git (.git/)",
        patterns: &[".git/"],
    },
];

pub struct IgnoreFilter {
    root: std::path::PathBuf,
    safety_matcher: Gitignore,
    user_matcher: Gitignore,
}

impl IgnoreFilter {
    pub fn from_patterns(root: &Path, patterns: &[String]) -> Self {
        let mut safety_builder = GitignoreBuilder::new(root);
        for pat in INTERNAL_SAFETY_PATTERNS {
            let _ = safety_builder.add_line(None, pat);
        }
        let safety_matcher = safety_builder
            .build()
            .unwrap_or_else(|_| Gitignore::empty());

        // Validate each user pattern independently so one malformed glob never disables other rules.
        let mut user_builder = GitignoreBuilder::new(root);
        for pat in patterns {
            let trimmed = pat.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let mut probe = GitignoreBuilder::new(root);
            if probe.add_line(None, trimmed).is_ok() && probe.build().is_ok() {
                let _ = user_builder.add_line(None, trimmed);
            }
        }
        let ignore_file = root.join(".deltadropignore");
        if ignore_file.is_file() {
            if let Ok(raw) = std::fs::read_to_string(&ignore_file) {
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    let mut probe = GitignoreBuilder::new(root);
                    if probe.add_line(None, trimmed).is_ok() && probe.build().is_ok() {
                        let _ = user_builder.add_line(None, trimmed);
                    }
                }
            }
        }
        let user_matcher = user_builder
            .build()
            .unwrap_or_else(|_| Gitignore::empty());

        Self {
            root: root.to_path_buf(),
            safety_matcher,
            user_matcher,
        }
    }

    pub fn should_sync(&self, rel_path: &str, is_dir: bool) -> bool {
        let check_path = self.root.join(rel_path);
        // Safety patterns always take precedence and cannot be negated by user rules.
        if self
            .safety_matcher
            .matched_path_or_any_parents(&check_path, is_dir)
            .is_ignore()
        {
            return false;
        }
        !self
            .user_matcher
            .matched_path_or_any_parents(&check_path, is_dir)
            .is_ignore()
    }

    pub fn test_path_ignored(&self, sample_rel_path: &str) -> bool {
        let normalized = sample_rel_path.trim().replace('\\', "/");
        let is_dir = normalized.ends_with('/');
        let rel = normalized.trim_matches('/');
        if rel.is_empty() {
            return false;
        }
        !self.should_sync(rel, is_dir)
    }
}

/// Auto-detects project markers in `dir` (up to 2 subfolder levels deep) and returns matching ignore patterns.
pub fn detect_project_ignore_patterns(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let mut push_preset = |name: &str| {
        if let Some(preset) = IGNORE_PRESETS.iter().find(|p| p.name == name) {
            for &pat in preset.patterns {
                if !out.iter().any(|p: &String| p == pat) {
                    out.push(pat.to_string());
                }
            }
        }
    };

    push_preset("OS Junk");

    let mut dirs_to_check = vec![(dir.to_path_buf(), 0usize)];
    let mut visited = 0usize;
    while let Some((cur, depth)) = dirs_to_check.pop() {
        if visited > 128 {
            break;
        }
        visited += 1;

        if cur.join("Cargo.toml").is_file() {
            push_preset("Rust");
        }
        if cur.join("package.json").is_file() {
            push_preset("Node / Web");
        }
        if cur.join("Assets").is_dir() && cur.join("ProjectSettings").is_dir() {
            push_preset("Unity");
        }
        if cur.join(".venv").is_dir()
            || cur.join("venv").is_dir()
            || cur.join("pyproject.toml").is_file()
            || cur.join("requirements.txt").is_file()
        {
            push_preset("Python");
        }
        if cur.join("CMakeLists.txt").is_file() || cur.join(".vs").is_dir() {
            push_preset("C / C++ / IDE");
        }

        if let Ok(rd) = std::fs::read_dir(&cur) {
            for entry in rd.flatten() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.ends_with(".csproj") || name_str.ends_with(".sln") {
                    push_preset(".NET / C#");
                }
                if depth < 2
                    && entry.file_type().is_ok_and(|ft| ft.is_dir())
                    && !matches!(
                        name_str.as_ref(),
                        ".git"
                            | "target"
                            | "node_modules"
                            | "Library"
                            | "Temp"
                            | "bin"
                            | "obj"
                            | ".venv"
                            | "venv"
                            | ".vs"
                            | ".idea"
                            | "dist"
                            | "build"
                    )
                {
                    dirs_to_check.push((entry.path(), depth + 1));
                }
            }
        }
    }
    out
}

/// Computes `(file_count, total_bytes)` of files in `root` that would be synced under `patterns`.
pub fn estimate_sync_size(root: &Path, patterns: &[String]) -> (usize, u64) {
    let filter = IgnoreFilter::from_patterns(root, patterns);
    let mut files = 0usize;
    let mut bytes = 0u64;
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            let Ok(rel_os) = path.strip_prefix(root) else {
                continue;
            };
            let rel = rel_os.to_string_lossy().replace('\\', "/");
            if rel.is_empty() {
                continue;
            }
            if ft.is_dir() {
                if filter.should_sync(&rel, true) {
                    stack.push(path);
                }
            } else if ft.is_file() && filter.should_sync(&rel, false) {
                if let Ok(m) = entry.metadata() {
                    files += 1;
                    bytes = bytes.saturating_add(m.len());
                }
            }
        }
    }
    (files, bytes)
}

pub fn preset_is_enabled(patterns: &[String], preset: &IgnorePreset) -> bool {
    preset
        .patterns
        .iter()
        .any(|pat| patterns.iter().any(|p| p == pat))
}

pub fn toggle_preset_patterns(patterns: &mut Vec<String>, preset: &IgnorePreset, enable: bool) {
    if enable {
        for &pat in preset.patterns {
            if !patterns.iter().any(|p| p == pat) {
                patterns.push(pat.to_string());
            }
        }
    } else {
        patterns.retain(|p| !preset.patterns.contains(&p.as_str()));
    }
}

pub fn write_ignore_file(root: &Path, patterns: &[String]) -> std::io::Result<()> {
    if !root.is_dir() {
        return Ok(());
    }
    let ignore_path = root.join(".deltadropignore");
    let clean: Vec<&str> = patterns
        .iter()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    if clean.is_empty() {
        if ignore_path.is_file() {
            let _ = std::fs::remove_file(&ignore_path);
        }
        return Ok(());
    }
    let mut body = clean.join("\n");
    body.push('\n');
    let tmp_path = root.join(".deltadropignore.tmp");
    std::fs::write(&tmp_path, body)?;
    if ignore_path.exists() {
        let _ = std::fs::remove_file(&ignore_path);
    }
    std::fs::rename(&tmp_path, &ignore_path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_unity_and_rust_and_filters_paths() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("Assets")).unwrap();
        std::fs::create_dir_all(dir.path().join("ProjectSettings")).unwrap();
        std::fs::write(dir.path().join("Cargo.toml"), "[package]\n").unwrap();

        let mut pats = detect_project_ignore_patterns(dir.path());
        let filter = IgnoreFilter::from_patterns(dir.path(), &pats);
        assert!(!filter.should_sync("Library/ArtifactDB", false));
        assert!(!filter.should_sync("target/debug/app.exe", false));
        assert!(!filter.should_sync(".DS_Store", false));
        assert!(!filter.should_sync(".git/index.lock", false));
        assert!(filter.should_sync(".git/HEAD", false));
        assert!(!filter.should_sync("foo.sync-conflict-pc-123.cs", false));
        assert!(filter.should_sync("Assets/Scripts/Player.cs", false));
        assert!(filter.should_sync("src/main.rs", false));

        // Toggling the optional Git preset on ignores .git/
        let git_preset = IGNORE_PRESETS.iter().find(|p| p.name == "Git (.git/)").unwrap();
        toggle_preset_patterns(&mut pats, git_preset, true);
        let git_ignored = IgnoreFilter::from_patterns(dir.path(), &pats);
        assert!(!git_ignored.should_sync(".git/HEAD", false));
    }

    #[test]
    fn user_negation_cannot_override_safety_patterns() {
        let dir = tempfile::tempdir().unwrap();
        let pats = vec!["!*.json".to_string(), "[invalid-glob".to_string(), "*.log".to_string()];
        let filter = IgnoreFilter::from_patterns(dir.path(), &pats);
        assert!(!filter.should_sync(".deltadrop-baseline.json", false));
        assert!(!filter.should_sync("app.log", false));
        assert!(filter.should_sync("data.json", false));
    }
}
