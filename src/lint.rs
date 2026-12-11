use crate::budgets::Budgets;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const ZERO_UNSAFE_POLICY_CRATES: [&str; 3] = ["svc-iommu", "drv-host-gpu", "compat-linux"];

pub fn is_zero_unsafe_policy_crate(name: &str) -> bool {
    ZERO_UNSAFE_POLICY_CRATES.contains(&name)
}

#[derive(Clone, Debug, Default)]
pub struct CrateMetrics {
    pub name: String,
    pub loc: usize,
    pub unsafe_blocks: usize,
    pub missing_safety_comments: Vec<String>,
    pub forbidden_patterns: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct AuditReport {
    pub metrics: Vec<CrateMetrics>,
    pub violations: Vec<String>,
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    paths.sort();
    for p in paths {
        if p.is_dir() {
            let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
            if name == "target" || name == ".git" {
                continue;
            }
            collect_rs_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(p);
        }
    }
}

fn is_unsafe_token(line: &str) -> bool {
    let trimmed = line.trim();
    if trimmed.starts_with("//") {
        return false;
    }
    let code = trimmed.split("//").next().unwrap_or("");
    code.contains("unsafe {")
        || code.contains("unsafe{")
        || code.starts_with("unsafe fn ")
        || code.contains(" pub unsafe fn ")
        || code.starts_with("pub unsafe fn ")
        || code.starts_with("pub(crate) unsafe fn ")
        || code.starts_with("unsafe impl ")
        || code.starts_with("unsafe trait ")
        || code.starts_with("pub unsafe trait ")
        || code.starts_with("unsafe extern ")
}

fn non_test_code_compact(src: &str) -> String {
    let mut out = String::new();
    let mut in_block_comment = false;
    for raw in src.lines() {
        let t = raw.trim();
        if t.starts_with("#[cfg(test)]") {
            break;
        }
        if in_block_comment {
            if t.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if t.starts_with("/*") {
            if !t.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        if t.is_empty() || t.starts_with("//") {
            continue;
        }
        let code = t.split("//").next().unwrap_or("");
        for ch in code.chars() {
            if !ch.is_ascii_whitespace() {
                out.push(ch);
            }
        }
    }
    out
}

fn crate_has_forbid_unsafe(src_dir: &Path) -> bool {
    let lib_rs = src_dir.join("lib.rs");
    let main_rs = src_dir.join("main.rs");
    let root = if lib_rs.exists() {
        lib_rs
    } else if main_rs.exists() {
        main_rs
    } else {
        return false;
    };
    let Ok(src) = fs::read_to_string(root) else {
        return false;
    };
    non_test_code_compact(&src).contains("#![forbid(unsafe_code)]")
}

fn has_allow_unsafe(files: &[PathBuf]) -> bool {
    for file in files {
        let Ok(src) = fs::read_to_string(file) else {
            continue;
        };
        if non_test_code_compact(&src).contains("allow(unsafe_code)") {
            return true;
        }
    }
    false
}

fn check_zero_unsafe_policy_into(
    name: &str,
    src_dir: &Path,
    files: &[PathBuf],
    m: &CrateMetrics,
    violations: &mut Vec<String>,
) {
    if !crate_has_forbid_unsafe(src_dir) {
        violations.push(format!(
            "{name}: zero-unsafe policy crate must declare #![forbid(unsafe_code)]"
        ));
    }
    if has_allow_unsafe(files) {
        violations.push(format!(
            "{name}: zero-unsafe policy crate must not use allow(unsafe_code)"
        ));
    }
    if m.unsafe_blocks > 0 {
        violations.push(format!(
            "{name} zero-unsafe policy crate has {} unsafe blocks (ceiling 0)",
            m.unsafe_blocks
        ));
    }
}

pub fn check_zero_unsafe_crate(name: &str, crate_dir: &Path) -> Result<CrateMetrics, Vec<String>> {
    let src_dir = crate_dir.join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    let m = scan_files(name, &files, true, true);
    let mut violations = Vec::new();
    for miss in &m.missing_safety_comments {
        violations.push(format!(
            "{name}: unsafe block missing // SAFETY: comment at {miss}"
        ));
    }
    for pat in &m.forbidden_patterns {
        violations.push(format!("{name}: {pat}"));
    }
    check_zero_unsafe_policy_into(name, &src_dir, &files, &m, &mut violations);
    if violations.is_empty() {
        Ok(m)
    } else {
        Err(violations)
    }
}

fn scan_files(name: &str, files: &[PathBuf], strict_nasa: bool, forbid_fmt: bool) -> CrateMetrics {
    let mut m = CrateMetrics {
        name: name.to_string(),
        ..Default::default()
    };

    for file in files {
        let Ok(src) = fs::read_to_string(file) else {
            continue;
        };
        let lines: Vec<&str> = src.lines().collect();
        let mut in_block_comment = false;
        let mut in_test_mod = false;

        for (idx, raw) in lines.iter().enumerate() {
            let t = raw.trim();
            if t.starts_with("#[cfg(test)]") {
                in_test_mod = true;
            }
            if in_block_comment {
                if t.contains("*/") {
                    in_block_comment = false;
                }
                continue;
            }
            if t.starts_with("/*") {
                if !t.contains("*/") {
                    in_block_comment = true;
                }
                continue;
            }
            if t.is_empty() || t.starts_with("//") {
                continue;
            }
            if !in_test_mod {
                m.loc += 1;
            }

            if !in_test_mod && is_unsafe_token(raw) {
                m.unsafe_blocks += 1;
                if strict_nasa {
                    let start = idx.saturating_sub(3);
                    let has_safety = lines[start..=idx].iter().any(|l| l.contains("// SAFETY:"));
                    if !has_safety {
                        m.missing_safety_comments
                            .push(format!("{}:{}", file.display(), idx + 1));
                    }
                }
            }

            if strict_nasa && !in_test_mod {
                let code = t.split("//").next().unwrap_or("");
                if code.contains(".unwrap()")
                    || code.contains(".expect(")
                    || code.contains("panic!(")
                    || code.contains("todo!(")
                    || code.contains("unimplemented!(")
                {
                    m.forbidden_patterns.push(format!(
                        "{}:{}: forbidden panic/unwrap in no_std kernel/driver",
                        file.display(),
                        idx + 1
                    ));
                }
                if forbid_fmt
                    && (code.contains("core::fmt")
                        || code.contains("format_args!(")
                        || code.contains("write!("))
                {
                    m.forbidden_patterns.push(format!(
                        "{}:{}: forbidden core::fmt in release kernel/driver",
                        file.display(),
                        idx + 1
                    ));
                }
            }
        }
    }

    m
}

pub fn audit_workspace(workspace_root: &Path, budgets: &Budgets) -> AuditReport {
    let mut report = AuditReport::default();

    // 1. abi
    let abi_src = workspace_root.join("abi/src");
    if abi_src.exists() {
        let mut files = Vec::new();
        collect_rs_files(&abi_src, &mut files);
        let m = scan_files("g-0s-abi", &files, true, true);
        if m.loc > 600 {
            report
                .violations
                .push(format!("g-0s-abi LOC {} > 600", m.loc));
        }
        if m.unsafe_blocks > 0 {
            report
                .violations
                .push(format!("g-0s-abi unsafe blocks {} > 0", m.unsafe_blocks));
        }
        push_metrics(&mut report, m);
    }

    // 2. kernel core vs arch HALs
    let kernel_src = workspace_root.join("kernel/src");
    if kernel_src.exists() {
        let mut all = Vec::new();
        collect_rs_files(&kernel_src, &mut all);
        let mut core_files = Vec::new();
        let mut aarch64_files = Vec::new();
        let mut x86_files = Vec::new();
        let mut riscv_files = Vec::new();

        for f in all {
            let s = f.to_string_lossy();
            if s.contains("/arch/aarch64") {
                aarch64_files.push(f);
            } else if s.contains("/arch/x86_64") {
                x86_files.push(f);
            } else if s.contains("/arch/riscv64") {
                riscv_files.push(f);
            } else {
                core_files.push(f);
            }
        }

        let core_m = scan_files("g-0s-kernel/core", &core_files, true, true);
        if core_m.loc > budgets.kernel_core_loc {
            report.violations.push(format!(
                "kernel_core LOC {} > {}",
                core_m.loc, budgets.kernel_core_loc
            ));
        }
        if core_m.unsafe_blocks > budgets.kernel_core_max_unsafe {
            report.violations.push(format!(
                "kernel_core unsafe {} > {}",
                core_m.unsafe_blocks, budgets.kernel_core_max_unsafe
            ));
        }
        push_metrics(&mut report, core_m);

        let arm_m = scan_files("g-0s-kernel/arch/aarch64", &aarch64_files, true, true);
        if arm_m.loc > budgets.arch_hal_loc {
            report.violations.push(format!(
                "arch/aarch64 LOC {} > {}",
                arm_m.loc, budgets.arch_hal_loc
            ));
        }
        if arm_m.unsafe_blocks > budgets.arch_aarch64_max_unsafe {
            report.violations.push(format!(
                "arch/aarch64 unsafe {} > {}",
                arm_m.unsafe_blocks, budgets.arch_aarch64_max_unsafe
            ));
        }
        push_metrics(&mut report, arm_m);

        let x86_m = scan_files("g-0s-kernel/arch/x86_64", &x86_files, true, true);
        if x86_m.loc > budgets.arch_hal_loc {
            report.violations.push(format!(
                "arch/x86_64 LOC {} > {}",
                x86_m.loc, budgets.arch_hal_loc
            ));
        }
        if x86_m.unsafe_blocks > budgets.arch_x86_64_max_unsafe {
            report.violations.push(format!(
                "arch/x86_64 unsafe {} > {}",
                x86_m.unsafe_blocks, budgets.arch_x86_64_max_unsafe
            ));
        }
        push_metrics(&mut report, x86_m);

        let rv_m = scan_files("g-0s-kernel/arch/riscv64", &riscv_files, true, true);
        if rv_m.loc > budgets.arch_hal_loc {
            report.violations.push(format!(
                "arch/riscv64 LOC {} > {}",
                rv_m.loc, budgets.arch_hal_loc
            ));
        }
        push_metrics(&mut report, rv_m);
    }

    // 3. base userspace components + zero-unsafe V2 policy crates
    let mut audited_policy_crates = BTreeSet::new();
    let base_crates = workspace_root.join("base/crates");
    if let Ok(entries) = fs::read_dir(&base_crates) {
        let mut dirs: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
        dirs.sort();
        for d in dirs {
            if !d.is_dir() {
                continue;
            }
            let name = d.file_name().and_then(|s| s.to_str()).unwrap_or("unknown");
            audit_userspace_crate(name, &d, budgets, &mut report);
            if is_zero_unsafe_policy_crate(name) {
                audited_policy_crates.insert(name.to_string());
            }
        }
    }

    // 4. top-level zero-unsafe V2 policy crates if present outside base/crates
    for &name in &ZERO_UNSAFE_POLICY_CRATES {
        if audited_policy_crates.contains(name) {
            continue;
        }
        let d = workspace_root.join(name);
        if d.join("src").is_dir() {
            audit_userspace_crate(name, &d, budgets, &mut report);
        }
    }

    report
}

fn audit_userspace_crate(
    name: &str,
    crate_dir: &Path,
    budgets: &Budgets,
    report: &mut AuditReport,
) {
    let src_dir = crate_dir.join("src");
    let mut files = Vec::new();
    collect_rs_files(&src_dir, &mut files);
    let is_zero_unsafe_policy = is_zero_unsafe_policy_crate(name);
    let is_driver = name.starts_with("drv-") && !is_zero_unsafe_policy;
    let is_pure_service = name.starts_with("svc-") || name == "ui-sbm" || name == "g-0s-init";
    let m = scan_files(name, &files, true, true);
    if m.loc > budgets.userspace_component_loc {
        report.violations.push(format!(
            "{name} LOC {} > {}",
            m.loc, budgets.userspace_component_loc
        ));
    }
    if is_driver && m.unsafe_blocks > budgets.userspace_driver_max_unsafe {
        report.violations.push(format!(
            "{name} unsafe {} > {}",
            m.unsafe_blocks, budgets.userspace_driver_max_unsafe
        ));
    }
    if is_zero_unsafe_policy {
        check_zero_unsafe_policy_into(name, &src_dir, &files, &m, &mut report.violations);
    } else if is_pure_service && m.unsafe_blocks > 0 {
        report.violations.push(format!(
            "{name} pure service has {} unsafe blocks (ceiling 0)",
            m.unsafe_blocks
        ));
    }
    push_metrics(report, m);
}

fn push_metrics(report: &mut AuditReport, m: CrateMetrics) {
    for miss in &m.missing_safety_comments {
        report.violations.push(format!(
            "{}: unsafe block missing // SAFETY: comment at {miss}",
            m.name
        ));
    }
    for pat in &m.forbidden_patterns {
        report.violations.push(format!("{}: {pat}", m.name));
    }
    report.metrics.push(m);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempDirGuard {
        path: PathBuf,
    }

    impl TempDirGuard {
        fn new(tag: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let path = std::env::temp_dir().join(format!(
                "g0s_oracles_lint_{tag}_{}_{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp test dir");
            Self { path }
        }

        fn write(&self, rel: &str, content: &str) {
            let full = self.path.join(rel);
            if let Some(parent) = full.parent() {
                fs::create_dir_all(parent).expect("create parent dirs");
            }
            fs::write(full, content).expect("write test file");
        }
    }

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.path);
        }
    }

    #[test]
    fn zero_unsafe_policy_crates_pass_with_forbid_and_no_unsafe() {
        let dir = TempDirGuard::new("pass");
        for name in ZERO_UNSAFE_POLICY_CRATES {
            dir.write(
                &format!("base/crates/{name}/src/lib.rs"),
                "#![no_std]\n#![forbid(unsafe_code)]\npub fn ok() -> u32 { 42 }\n",
            );
            assert!(
                check_zero_unsafe_crate(name, &dir.path.join("base/crates").join(name)).is_ok(),
                "{name} should pass zero-unsafe check"
            );
        }
        // Bare-metal stub main.rs without forbid(unsafe_code) and without unsafe blocks stays valid when lib.rs forbids unsafe_code.
        dir.write(
            "base/crates/svc-iommu/src/main.rs",
            "#![no_std]\n#![no_main]\npub fn _start() {}\n",
        );

        let budgets = Budgets::parse(include_str!("../budgets.toml")).expect("parse budgets");
        let report = audit_workspace(&dir.path, &budgets);
        assert!(
            report.violations.is_empty(),
            "expected no violations, got: {:?}",
            report.violations
        );
    }

    #[test]
    fn zero_unsafe_policy_rejects_missing_forbid_and_commented_forbid() {
        let dir = TempDirGuard::new("missing_forbid");
        dir.write(
            "base/crates/drv-host-gpu/src/lib.rs",
            "#![no_std]\n// #![forbid(unsafe_code)]\npub fn pure() -> u32 { 1 }\n",
        );
        let errs =
            check_zero_unsafe_crate("drv-host-gpu", &dir.path.join("base/crates/drv-host-gpu"))
                .unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("must declare #![forbid(unsafe_code)]")),
            "unexpected errors: {errs:?}"
        );

        let budgets = Budgets::parse(include_str!("../budgets.toml")).expect("parse budgets");
        let report = audit_workspace(&dir.path, &budgets);
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.contains("drv-host-gpu") && v.contains("forbid(unsafe_code)")),
            "unexpected violations: {:?}",
            report.violations
        );
    }

    #[test]
    fn zero_unsafe_policy_rejects_unsafe_blocks_even_with_drv_prefix() {
        let dir = TempDirGuard::new("unsafe_block");
        dir.write(
            "base/crates/drv-host-gpu/src/lib.rs",
            "#![no_std]\n#![forbid(unsafe_code)]\npub fn bad() -> u32 {\n    // SAFETY: test\n    unsafe { 1 }\n}\n",
        );
        let budgets = Budgets::parse(include_str!("../budgets.toml")).expect("parse budgets");
        let report = audit_workspace(&dir.path, &budgets);
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.contains("drv-host-gpu") && v.contains("ceiling 0")),
            "drv-host-gpu must reject unsafe blocks despite drv- prefix: {:?}",
            report.violations
        );

        dir.write(
            "base/crates/compat-linux/src/lib.rs",
            "#![no_std]\n#![forbid(unsafe_code)]\n#[allow(unsafe_code)]\npub fn x() {}\n",
        );
        let errs =
            check_zero_unsafe_crate("compat-linux", &dir.path.join("base/crates/compat-linux"))
                .unwrap_err();
        assert!(
            errs.iter().any(|e| e.contains("allow(unsafe_code)")),
            "expected allow(unsafe_code) violation: {errs:?}"
        );
    }
}
