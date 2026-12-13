use crate::budgets::Budgets;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

pub const ZERO_UNSAFE_POLICY_CRATES: [&str; 6] = [
    "svc-iommu",
    "drv-host-gpu",
    "drv-host-win10",
    "drv-host-driverkit",
    "compat-linux",
    "compat-android",
];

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

fn scan_files_detailed(
    name: &str,
    files: &[PathBuf],
    strict_nasa: bool,
    forbid_fmt: bool,
) -> (CrateMetrics, Vec<(PathBuf, usize)>) {
    let mut m = CrateMetrics {
        name: name.to_string(),
        ..Default::default()
    };
    let mut file_locs = Vec::with_capacity(files.len());

    for file in files {
        let Ok(src) = fs::read_to_string(file) else {
            continue;
        };
        let lines: Vec<&str> = src.lines().collect();
        let mut in_block_comment = false;
        let mut in_test_mod = false;
        let mut file_loc = 0usize;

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
                file_loc += 1;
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
        file_locs.push((file.clone(), file_loc));
    }

    (m, file_locs)
}

fn scan_files(name: &str, files: &[PathBuf], strict_nasa: bool, forbid_fmt: bool) -> CrateMetrics {
    scan_files_detailed(name, files, strict_nasa, forbid_fmt).0
}

fn check_file_locs(
    scope: &str,
    file_locs: &[(PathBuf, usize)],
    max_file_loc: usize,
    violations: &mut Vec<String>,
) {
    for (path, loc) in file_locs {
        if *loc >= max_file_loc {
            violations.push(format!(
                "{scope}: {} non-test LOC {loc} >= max_file_loc {max_file_loc}",
                path.display()
            ));
        }
    }
}

fn is_v2_arch_leaf(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|s| s.to_str()),
        Some("iommu.rs" | "vm.rs")
    )
}

fn audit_arch_hal(
    label: &str,
    component_name: &str,
    files: &[PathBuf],
    max_unsafe: Option<usize>,
    budgets: &Budgets,
    report: &mut AuditReport,
) {
    let (m, file_locs) = scan_files_detailed(component_name, files, true, true);
    let mut v1_loc = 0usize;
    for (path, loc) in &file_locs {
        if is_v2_arch_leaf(path) {
            let leaf = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("leaf");
            if *loc > budgets.v2_arch_iommu_leaf_loc {
                report.violations.push(format!(
                    "{label}/{leaf} LOC {} > {}",
                    *loc, budgets.v2_arch_iommu_leaf_loc
                ));
            }
        } else {
            v1_loc += *loc;
        }
    }
    if v1_loc > budgets.arch_hal_loc {
        report
            .violations
            .push(format!("{label} LOC {} > {}", v1_loc, budgets.arch_hal_loc));
    }
    check_file_locs(label, &file_locs, budgets.max_file_loc, &mut report.violations);
    if let Some(ceiling) = max_unsafe {
        if m.unsafe_blocks > ceiling {
            report
                .violations
                .push(format!("{label} unsafe {} > {}", m.unsafe_blocks, ceiling));
        }
    }
    push_metrics(report, m);
}

pub fn audit_workspace(workspace_root: &Path, budgets: &Budgets) -> AuditReport {
    let mut report = AuditReport::default();

    // 1. abi
    let abi_src = workspace_root.join("abi/src");
    if abi_src.exists() {
        let mut files = Vec::new();
        collect_rs_files(&abi_src, &mut files);
        let (m, file_locs) = scan_files_detailed("g-0s-abi", &files, true, true);
        if m.loc > 600 {
            report
                .violations
                .push(format!("g-0s-abi LOC {} > 600", m.loc));
        }
        check_file_locs(
            "g-0s-abi",
            &file_locs,
            budgets.max_file_loc,
            &mut report.violations,
        );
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

        let (core_m, core_file_locs) =
            scan_files_detailed("g-0s-kernel/core", &core_files, true, true);
        if core_m.loc > budgets.kernel_core_loc {
            report.violations.push(format!(
                "kernel_core LOC {} > {}",
                core_m.loc, budgets.kernel_core_loc
            ));
        }
        check_file_locs(
            "kernel_core",
            &core_file_locs,
            budgets.max_file_loc,
            &mut report.violations,
        );
        if core_m.unsafe_blocks > budgets.kernel_core_max_unsafe {
            report.violations.push(format!(
                "kernel_core unsafe {} > {}",
                core_m.unsafe_blocks, budgets.kernel_core_max_unsafe
            ));
        }
        push_metrics(&mut report, core_m);

        audit_arch_hal(
            "arch/aarch64",
            "g-0s-kernel/arch/aarch64",
            &aarch64_files,
            Some(budgets.arch_aarch64_max_unsafe),
            budgets,
            &mut report,
        );
        audit_arch_hal(
            "arch/x86_64",
            "g-0s-kernel/arch/x86_64",
            &x86_files,
            Some(budgets.arch_x86_64_max_unsafe),
            budgets,
            &mut report,
        );
        audit_arch_hal(
            "arch/riscv64",
            "g-0s-kernel/arch/riscv64",
            &riscv_files,
            None,
            budgets,
            &mut report,
        );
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
    let (m, file_locs) = scan_files_detailed(name, &files, true, true);
    let loc_ceiling = if is_zero_unsafe_policy {
        budgets.v2_userspace_component_loc
    } else {
        budgets.userspace_component_loc
    };
    if m.loc > loc_ceiling {
        report
            .violations
            .push(format!("{name} LOC {} > {}", m.loc, loc_ceiling));
    }
    check_file_locs(name, &file_locs, budgets.max_file_loc, &mut report.violations);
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
        assert_eq!(
            ZERO_UNSAFE_POLICY_CRATES,
            [
                "svc-iommu",
                "drv-host-gpu",
                "drv-host-win10",
                "drv-host-driverkit",
                "compat-linux",
                "compat-android",
            ]
        );
        let dir = TempDirGuard::new("pass");
        for name in ZERO_UNSAFE_POLICY_CRATES {
            assert!(is_zero_unsafe_policy_crate(name));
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

    #[test]
    fn zero_unsafe_policy_rejects_win10_driverkit_and_android_violations() {
        let dir = TempDirGuard::new("win10_driverkit_android");
        dir.write(
            "base/crates/drv-host-win10/src/lib.rs",
            "#![no_std]\n#![forbid(unsafe_code)]\npub fn bad() -> u32 {\n    // SAFETY: test\n    unsafe { 7 }\n}\n",
        );
        dir.write(
            "base/crates/drv-host-driverkit/src/lib.rs",
            "#![no_std]\n#[allow(unsafe_code)]\npub fn bad_dext() -> u32 {\n    // SAFETY: test\n    unsafe { 9 }\n}\n",
        );
        dir.write(
            "base/crates/compat-android/src/lib.rs",
            "#![no_std]\npub fn missing_forbid() -> u32 { 1 }\n",
        );
        let budgets = Budgets::parse(include_str!("../budgets.toml")).expect("parse budgets");
        let report = audit_workspace(&dir.path, &budgets);
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.contains("drv-host-win10") && v.contains("ceiling 0")),
            "drv-host-win10 must enforce 0 unsafe blocks: {:?}",
            report.violations
        );
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.contains("drv-host-driverkit") && v.contains("forbid(unsafe_code)")),
            "drv-host-driverkit must require #![forbid(unsafe_code)]: {:?}",
            report.violations
        );
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.contains("drv-host-driverkit") && v.contains("allow(unsafe_code)")),
            "drv-host-driverkit must reject allow(unsafe_code): {:?}",
            report.violations
        );
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.contains("drv-host-driverkit") && v.contains("ceiling 0")),
            "drv-host-driverkit must enforce 0 unsafe blocks despite drv- prefix: {:?}",
            report.violations
        );
        assert!(
            report
                .violations
                .iter()
                .any(|v| v.contains("compat-android") && v.contains("forbid(unsafe_code)")),
            "compat-android must require #![forbid(unsafe_code)]: {:?}",
            report.violations
        );
    }

    #[test]
    fn v2_loc_ceilings_and_arch_iommu_leaves_are_enforced() {
        fn synth_lines(n: usize, prefix: &str) -> String {
            (0..n)
                .map(|i| format!("pub const {prefix}_{i}: u32 = {i};"))
                .collect::<Vec<_>>()
                .join("\n")
        }

        let dir = TempDirGuard::new("v2_loc");
        // V2 policy crate at 1100 LOC across two <1000 LOC files passes v2_userspace_component (2000).
        dir.write(
            "base/crates/svc-iommu/src/lib.rs",
            &format!("#![no_std]\n#![forbid(unsafe_code)]\npub mod part;\n{}\n", synth_lines(550, "A")),
        );
        dir.write(
            "base/crates/svc-iommu/src/part.rs",
            &synth_lines(550, "B"),
        );
        // arch/aarch64: 500 LOC + 14 unsafe in mod.rs, 500 LOC + 5 unsafe in iommu.rs -> passes!
        let arm_unsafe = (0..14)
            .map(|i| format!("pub fn u_{i}() {{ // SAFETY: test\n    unsafe {{ core::hint::black_box({i}); }}\n}}"))
            .collect::<Vec<_>>()
            .join("\n");
        let iommu_unsafe = (0..5)
            .map(|i| format!("pub fn i_{i}() {{ // SAFETY: test\n    unsafe {{ core::hint::black_box({i}); }}\n}}"))
            .collect::<Vec<_>>()
            .join("\n");
        dir.write(
            "kernel/src/arch/aarch64/mod.rs",
            &format!("{arm_unsafe}\n{}\n", synth_lines(450, "ARM")),
        );
        dir.write(
            "kernel/src/arch/aarch64/iommu.rs",
            &format!("{iommu_unsafe}\n{}\n", synth_lines(450, "IOMMU")),
        );
        // arch/x86_64: mod.rs (400 + 18 unsafe) + wdt.rs (150 + 4 unsafe) + iommu.rs (450 + 6 unsafe) -> 550 V1, 450 iommu, 28 unsafe -> passes!
        let x86_mod_unsafe = (0..18)
            .map(|i| format!("pub fn xm_{i}() {{ // SAFETY: test\n    unsafe {{ core::hint::black_box({i}); }}\n}}"))
            .collect::<Vec<_>>()
            .join("\n");
        let x86_wdt_unsafe = (0..4)
            .map(|i| format!("pub fn xw_{i}() {{ // SAFETY: test\n    unsafe {{ core::hint::black_box({i}); }}\n}}"))
            .collect::<Vec<_>>()
            .join("\n");
        let x86_iommu_unsafe = (0..6)
            .map(|i| format!("pub fn xi_{i}() {{ // SAFETY: test\n    unsafe {{ core::hint::black_box({i}); }}\n}}"))
            .collect::<Vec<_>>()
            .join("\n");
        dir.write(
            "kernel/src/arch/x86_64/mod.rs",
            &format!("{x86_mod_unsafe}\n{}\n", synth_lines(360, "XMOD")),
        );
        dir.write(
            "kernel/src/arch/x86_64/wdt.rs",
            &format!("{x86_wdt_unsafe}\n{}\n", synth_lines(130, "XWDT")),
        );
        dir.write(
            "kernel/src/arch/x86_64/iommu.rs",
            &format!("{x86_iommu_unsafe}\n{}\n", synth_lines(450, "XIOM")),
        );

        let budgets = Budgets::parse(include_str!("../budgets.toml")).expect("parse budgets");
        let pass_report = audit_workspace(&dir.path, &budgets);
        assert!(
            pass_report.violations.is_empty(),
            "expected valid V2 LOC + arch iommu leaf to pass: {:?}",
            pass_report.violations
        );

        // Exceeding v2_arch_iommu_leaf (600) or arch_aarch64_max_unsafe (20) must fail.
        dir.write(
            "kernel/src/arch/aarch64/iommu.rs",
            &format!("{iommu_unsafe}\npub fn extra() {{ // SAFETY: test\n    unsafe {{ core::hint::black_box(99); }}\n}}\npub fn extra2() {{ // SAFETY: test\n    unsafe {{ core::hint::black_box(100); }}\n}}\n{}\n", synth_lines(610, "BIG_IOMMU")),
        );
        // Exceeding v2_userspace_component (2000) across modular files (< 1000 each) must fail.
        dir.write(
            "base/crates/svc-iommu/src/part2.rs",
            &synth_lines(950, "C"),
        );
        // Also test max_file_loc (>= 1000 non-test LOC) in a single file while keeping #[cfg(test)] exempted.
        dir.write(
            "base/crates/compat-android/src/lib.rs",
            &format!("#![no_std]\n#![forbid(unsafe_code)]\n{}\n#[cfg(test)]\nmod tests {{}}\n", synth_lines(998, "AND")),
        );
        let fail_report = audit_workspace(&dir.path, &budgets);
        assert!(
            fail_report
                .violations
                .iter()
                .any(|v| v.contains("arch/aarch64/iommu.rs LOC")),
            "expected iommu.rs LOC violation: {:?}",
            fail_report.violations
        );
        assert!(
            fail_report
                .violations
                .iter()
                .any(|v| v.contains("arch/aarch64 unsafe 21 > 20")),
            "expected combined arch/aarch64 unsafe violation: {:?}",
            fail_report.violations
        );
        assert!(
            fail_report
                .violations
                .iter()
                .any(|v| v.contains("svc-iommu LOC")),
            "expected v2_userspace_component LOC violation: {:?}",
            fail_report.violations
        );
        assert!(
            fail_report
                .violations
                .iter()
                .any(|v| v.contains("compat-android") && v.contains("max_file_loc")),
            "expected max_file_loc violation: {:?}",
            fail_report.violations
        );
    }

    #[test]
    fn v2_arch_vm_leaves_are_audited_individually_and_share_unsafe_ceiling() {
        fn synth_lines(n: usize, prefix: &str) -> String {
            (0..n)
                .map(|i| format!("pub const {prefix}_{i}: u32 = {i};"))
                .collect::<Vec<_>>()
                .join("\n")
        }
        fn synth_unsafe(n: usize, prefix: &str) -> String {
            (0..n)
                .map(|i| {
                    format!(
                        "pub fn {prefix}_{i}() {{ // SAFETY: test\n    unsafe {{ core::hint::black_box({i}); }}\n}}"
                    )
                })
                .collect::<Vec<_>>()
                .join("\n")
        }

        let dir = TempDirGuard::new("v2_vm_leaves");
        // arch/aarch64: mod.rs (400 + 14 unsafe) + iommu.rs (450 + 4 unsafe) + vm.rs (450 + 2 unsafe)
        // -> 400 V1 (<=600), 450 iommu.rs (<=600), 450 vm.rs (<=600), 20 combined unsafe (<=20) -> passes!
        dir.write(
            "kernel/src/arch/aarch64/mod.rs",
            &format!("{}\n{}\n", synth_unsafe(14, "au"), synth_lines(350, "AMOD")),
        );
        dir.write(
            "kernel/src/arch/aarch64/iommu.rs",
            &format!("{}\n{}\n", synth_unsafe(4, "ai"), synth_lines(430, "AIOM")),
        );
        dir.write(
            "kernel/src/arch/aarch64/vm.rs",
            &format!("{}\n{}\n", synth_unsafe(2, "av"), synth_lines(430, "AVM")),
        );

        // arch/x86_64: mod.rs (350 + 18 unsafe) + wdt.rs (150 + 4 unsafe) + iommu.rs (450 + 4 unsafe) + vm.rs (450 + 2 unsafe)
        // -> 500 V1 (<=600), 450 iommu.rs (<=600), 450 vm.rs (<=600), 28 combined unsafe (<=28) -> passes!
        dir.write(
            "kernel/src/arch/x86_64/mod.rs",
            &format!("{}\n{}\n", synth_unsafe(18, "xu"), synth_lines(290, "XMOD")),
        );
        dir.write(
            "kernel/src/arch/x86_64/wdt.rs",
            &format!("{}\n{}\n", synth_unsafe(4, "xw"), synth_lines(130, "XWDT")),
        );
        dir.write(
            "kernel/src/arch/x86_64/iommu.rs",
            &format!("{}\n{}\n", synth_unsafe(4, "xi"), synth_lines(430, "XIOM")),
        );
        dir.write(
            "kernel/src/arch/x86_64/vm.rs",
            &format!("{}\n{}\n", synth_unsafe(2, "xv"), synth_lines(430, "XVM")),
        );

        let budgets = Budgets::parse(include_str!("../budgets.toml")).expect("parse budgets");
        let pass_report = audit_workspace(&dir.path, &budgets);
        assert!(
            pass_report.violations.is_empty(),
            "expected valid V2 vm.rs leaves to pass: {:?}",
            pass_report.violations
        );

        // Exceeding 600 LOC in aarch64/vm.rs and exceeding 20 combined unsafe across aarch64 must fail;
        // exceeding 28 combined unsafe across x86_64 via vm.rs and 600 LOC in x86_64/vm.rs must fail.
        dir.write(
            "kernel/src/arch/aarch64/vm.rs",
            &format!("{}\n{}\n", synth_unsafe(3, "av"), synth_lines(600, "BIG_AVM")),
        );
        dir.write(
            "kernel/src/arch/x86_64/vm.rs",
            &format!("{}\n{}\n", synth_unsafe(3, "xv"), synth_lines(600, "BIG_XVM")),
        );

        let fail_report = audit_workspace(&dir.path, &budgets);
        assert!(
            fail_report
                .violations
                .iter()
                .any(|v| v.contains("arch/aarch64/vm.rs LOC")),
            "expected arch/aarch64/vm.rs LOC violation: {:?}",
            fail_report.violations
        );
        assert!(
            fail_report
                .violations
                .iter()
                .any(|v| v.contains("arch/x86_64/vm.rs LOC")),
            "expected arch/x86_64/vm.rs LOC violation: {:?}",
            fail_report.violations
        );
        assert!(
            fail_report
                .violations
                .iter()
                .any(|v| v.contains("arch/aarch64 unsafe 21 > 20")),
            "expected combined arch/aarch64 unsafe violation: {:?}",
            fail_report.violations
        );
        assert!(
            fail_report
                .violations
                .iter()
                .any(|v| v.contains("arch/x86_64 unsafe 29 > 28")),
            "expected combined arch/x86_64 unsafe violation: {:?}",
            fail_report.violations
        );
    }
}
