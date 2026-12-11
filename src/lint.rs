use crate::budgets::Budgets;
use std::fs;
use std::path::{Path, PathBuf};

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
        || code.starts_with("unsafe fn ")
        || code.contains(" pub unsafe fn ")
        || code.starts_with("pub unsafe fn ")
        || code.starts_with("pub(crate) unsafe fn ")
        || code.starts_with("unsafe impl ")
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

    // 3. base userspace components
    let base_crates = workspace_root.join("base/crates");
    if let Ok(entries) = fs::read_dir(&base_crates) {
        let mut dirs: Vec<PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
        dirs.sort();
        for d in dirs {
            if !d.is_dir() {
                continue;
            }
            let name = d.file_name().and_then(|s| s.to_str()).unwrap_or("unknown");
            let mut files = Vec::new();
            collect_rs_files(&d.join("src"), &mut files);
            let is_driver = name.starts_with("drv-");
            let is_pure_service =
                name.starts_with("svc-") || name == "ui-sbm" || name == "g-0s-init";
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
            if is_pure_service && m.unsafe_blocks > 0 {
                report.violations.push(format!(
                    "{name} pure service has {} unsafe blocks (ceiling 0)",
                    m.unsafe_blocks
                ));
            }
            push_metrics(&mut report, m);
        }
    }

    report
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
