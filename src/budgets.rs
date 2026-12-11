use std::fs;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Budgets {
    pub kernel_core_loc: usize,
    pub arch_hal_loc: usize,
    pub userspace_component_loc: usize,

    pub kernel_core_max_unsafe: usize,
    pub arch_aarch64_max_unsafe: usize,
    pub arch_x86_64_max_unsafe: usize,
    pub userspace_driver_max_unsafe: usize,

    pub kernel_elf_max: usize,
    pub init_elf_max: usize,
    pub driver_elf_max: usize,
    pub ui_elf_max: usize,
    pub total_v1_img_max: usize,

    pub aarch64_hvf_boot_to_ui_us_max: u64,
    pub x86_kvm_boot_to_ui_us_max: u64,
    pub ipc_roundtrip_cycles_max: u64,
    pub driver_restart_us_max: u64,
}

impl Budgets {
    pub fn load(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
        Self::parse(&raw)
    }

    pub fn parse(src: &str) -> Result<Self, String> {
        let mut section = "";
        let mut b = Self {
            kernel_core_loc: 0,
            arch_hal_loc: 0,
            userspace_component_loc: 0,
            kernel_core_max_unsafe: 0,
            arch_aarch64_max_unsafe: 0,
            arch_x86_64_max_unsafe: 0,
            userspace_driver_max_unsafe: 0,
            kernel_elf_max: 0,
            init_elf_max: 0,
            driver_elf_max: 0,
            ui_elf_max: 524_288,
            total_v1_img_max: 0,
            aarch64_hvf_boot_to_ui_us_max: 0,
            x86_kvm_boot_to_ui_us_max: 0,
            ipc_roundtrip_cycles_max: 0,
            driver_restart_us_max: 0,
        };

        for (idx, raw_line) in src.lines().enumerate() {
            let line = raw_line.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = &line[1..line.len() - 1];
                continue;
            }
            let (k, v) = line
                .split_once('=')
                .ok_or_else(|| format!("budgets.toml:{}: invalid entry", idx + 1))?;
            let key = k.trim();
            let val: u64 = v
                .trim()
                .parse()
                .map_err(|_| format!("budgets.toml:{}: non-integer value for {key}", idx + 1))?;
            match (section, key) {
                ("loc_ceilings", "kernel_core") => b.kernel_core_loc = val as usize,
                ("loc_ceilings", "arch_hal") => b.arch_hal_loc = val as usize,
                ("loc_ceilings", "userspace_component") => b.userspace_component_loc = val as usize,
                ("unsafe_ratchet", "kernel_core_max_blocks") => {
                    b.kernel_core_max_unsafe = val as usize
                }
                ("unsafe_ratchet", "arch_aarch64_max_blocks") => {
                    b.arch_aarch64_max_unsafe = val as usize
                }
                ("unsafe_ratchet", "arch_x86_64_max_blocks") => {
                    b.arch_x86_64_max_unsafe = val as usize
                }
                ("unsafe_ratchet", "userspace_driver_max_blocks") => {
                    b.userspace_driver_max_unsafe = val as usize
                }
                ("binary_size_bytes", "kernel_elf_max") => b.kernel_elf_max = val as usize,
                ("binary_size_bytes", "init_elf_max") => b.init_elf_max = val as usize,
                ("binary_size_bytes", "driver_elf_max") => b.driver_elf_max = val as usize,
                ("binary_size_bytes", "ui_elf_max") => b.ui_elf_max = val as usize,
                ("binary_size_bytes", "total_v1_img_max") => b.total_v1_img_max = val as usize,
                ("performance_targets", "aarch64_hvf_boot_to_ui_us_max") => {
                    b.aarch64_hvf_boot_to_ui_us_max = val
                }
                ("performance_targets", "x86_kvm_boot_to_ui_us_max") => {
                    b.x86_kvm_boot_to_ui_us_max = val
                }
                ("performance_targets", "ipc_roundtrip_cycles_max") => {
                    b.ipc_roundtrip_cycles_max = val
                }
                ("performance_targets", "driver_restart_us_max") => b.driver_restart_us_max = val,
                _ => {
                    return Err(format!(
                        "budgets.toml:{}: unknown key [{section}].{key}",
                        idx + 1
                    ))
                }
            }
        }
        if b.kernel_core_loc == 0 || b.total_v1_img_max == 0 {
            return Err("budgets.toml missing required entries".into());
        }
        Ok(b)
    }
}
