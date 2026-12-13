use std::fs;
use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Budgets {
    pub kernel_core_loc: usize,
    pub arch_hal_loc: usize,
    pub userspace_component_loc: usize,
    pub v2_arch_iommu_leaf_loc: usize,
    pub v2_userspace_component_loc: usize,
    pub max_file_loc: usize,

    pub kernel_core_max_unsafe: usize,
    pub arch_aarch64_max_unsafe: usize,
    pub arch_x86_64_max_unsafe: usize,
    pub userspace_driver_max_unsafe: usize,

    pub kernel_elf_max: usize,
    pub init_elf_max: usize,
    pub driver_elf_max: usize,
    pub ui_elf_max: usize,
    pub total_v1_img_max: usize,
    pub svc_iommu_elf_max: usize,
    pub drv_host_gpu_elf_max: usize,
    pub drv_host_win10_elf_max: usize,
    pub drv_host_driverkit_elf_max: usize,
    pub compat_linux_elf_max: usize,
    pub compat_android_elf_max: usize,

    pub aarch64_hvf_boot_to_ui_us_max: u64,
    pub x86_kvm_boot_to_ui_us_max: u64,
    pub ipc_roundtrip_cycles_max: u64,
    pub driver_restart_us_max: u64,
    pub iommu_map_us_max: u64,
    pub restricted_enter_us_max: u64,
    pub wait_many_us_max: u64,
    pub vm_compartment_restart_ms_max: u64,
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
            v2_arch_iommu_leaf_loc: 600,
            v2_userspace_component_loc: 2000,
            max_file_loc: 1000,
            kernel_core_max_unsafe: 0,
            arch_aarch64_max_unsafe: 0,
            arch_x86_64_max_unsafe: 0,
            userspace_driver_max_unsafe: 0,
            kernel_elf_max: 0,
            init_elf_max: 0,
            driver_elf_max: 0,
            ui_elf_max: 524_288,
            total_v1_img_max: 0,
            svc_iommu_elf_max: 131_072,
            drv_host_gpu_elf_max: 262_144,
            drv_host_win10_elf_max: 262_144,
            drv_host_driverkit_elf_max: 262_144,
            compat_linux_elf_max: 524_288,
            compat_android_elf_max: 524_288,
            aarch64_hvf_boot_to_ui_us_max: 0,
            x86_kvm_boot_to_ui_us_max: 0,
            ipc_roundtrip_cycles_max: 0,
            driver_restart_us_max: 0,
            iommu_map_us_max: 20,
            restricted_enter_us_max: 5,
            wait_many_us_max: 5,
            vm_compartment_restart_ms_max: 50,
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
                ("loc_ceilings", "v2_arch_iommu_leaf") => b.v2_arch_iommu_leaf_loc = val as usize,
                ("loc_ceilings", "v2_userspace_component") => {
                    b.v2_userspace_component_loc = val as usize
                }
                ("loc_ceilings", "max_file_loc") => b.max_file_loc = val as usize,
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
                ("binary_size_bytes", "svc_iommu_elf_max") => b.svc_iommu_elf_max = val as usize,
                ("binary_size_bytes", "drv_host_gpu_elf_max") => {
                    b.drv_host_gpu_elf_max = val as usize
                }
                ("binary_size_bytes", "drv_host_win10_elf_max") => {
                    b.drv_host_win10_elf_max = val as usize
                }
                ("binary_size_bytes", "drv_host_driverkit_elf_max") => {
                    b.drv_host_driverkit_elf_max = val as usize
                }
                ("binary_size_bytes", "compat_linux_elf_max") => {
                    b.compat_linux_elf_max = val as usize
                }
                ("binary_size_bytes", "compat_android_elf_max") => {
                    b.compat_android_elf_max = val as usize
                }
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
                ("performance_targets", "iommu_map_us_max") => b.iommu_map_us_max = val,
                ("performance_targets", "restricted_enter_us_max") => {
                    b.restricted_enter_us_max = val
                }
                ("performance_targets", "wait_many_us_max") => b.wait_many_us_max = val,
                ("performance_targets", "vm_compartment_restart_ms_max") => {
                    b.vm_compartment_restart_ms_max = val
                }
                _ => {
                    return Err(format!(
                        "budgets.toml:{}: unknown key [{section}].{key}",
                        idx + 1
                    ))
                }
            }
        }
        if b.kernel_core_loc == 0
            || b.v2_arch_iommu_leaf_loc == 0
            || b.v2_userspace_component_loc == 0
            || b.max_file_loc == 0
            || b.total_v1_img_max == 0
            || b.svc_iommu_elf_max == 0
            || b.drv_host_gpu_elf_max == 0
            || b.drv_host_win10_elf_max == 0
            || b.drv_host_driverkit_elf_max == 0
            || b.compat_linux_elf_max == 0
            || b.compat_android_elf_max == 0
            || b.iommu_map_us_max == 0
            || b.restricted_enter_us_max == 0
            || b.wait_many_us_max == 0
            || b.vm_compartment_restart_ms_max == 0
        {
            return Err("budgets.toml missing required entries or has zero ceiling".into());
        }
        Ok(b)
    }

    pub fn v2_elf_max(&self, component: &str) -> Option<usize> {
        match component {
            "svc-iommu" => Some(self.svc_iommu_elf_max),
            "drv-host-gpu" => Some(self.drv_host_gpu_elf_max),
            "drv-host-win10" => Some(self.drv_host_win10_elf_max),
            "drv-host-driverkit" => Some(self.drv_host_driverkit_elf_max),
            "compat-linux" => Some(self.compat_linux_elf_max),
            "compat-android" => Some(self.compat_android_elf_max),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_locked_budgets_toml_v1_and_v2() {
        let raw = include_str!("../budgets.toml");
        let b = Budgets::parse(raw).expect("locked budgets.toml must parse");

        // V1 gates preserved
        assert_eq!(b.kernel_core_loc, 3000);
        assert_eq!(b.arch_hal_loc, 600);
        assert_eq!(b.userspace_component_loc, 1000);
        assert_eq!(b.kernel_core_max_unsafe, 25);
        assert_eq!(b.arch_aarch64_max_unsafe, 20);
        assert_eq!(b.arch_x86_64_max_unsafe, 28);
        assert_eq!(b.userspace_driver_max_unsafe, 12);
        assert_eq!(b.kernel_elf_max, 98_304);
        assert_eq!(b.init_elf_max, 49_152);
        assert_eq!(b.driver_elf_max, 49_152);
        assert_eq!(b.ui_elf_max, 524_288);
        assert_eq!(b.total_v1_img_max, 2_621_440);

        // V2 LOC ceilings
        assert_eq!(b.v2_arch_iommu_leaf_loc, 600);
        assert_eq!(b.v2_userspace_component_loc, 2000);
        assert_eq!(b.max_file_loc, 1000);

        // V2 component ELF ceilings
        assert_eq!(b.svc_iommu_elf_max, 131_072);
        assert_eq!(b.drv_host_gpu_elf_max, 262_144);
        assert_eq!(b.drv_host_win10_elf_max, 262_144);
        assert_eq!(b.drv_host_driverkit_elf_max, 262_144);
        assert_eq!(b.compat_linux_elf_max, 524_288);
        assert_eq!(b.compat_android_elf_max, 524_288);
        assert_eq!(b.v2_elf_max("svc-iommu"), Some(131_072));
        assert_eq!(b.v2_elf_max("drv-host-gpu"), Some(262_144));
        assert_eq!(b.v2_elf_max("drv-host-win10"), Some(262_144));
        assert_eq!(b.v2_elf_max("drv-host-driverkit"), Some(262_144));
        assert_eq!(b.v2_elf_max("compat-linux"), Some(524_288));
        assert_eq!(b.v2_elf_max("compat-android"), Some(524_288));
        assert_eq!(b.v2_elf_max("unknown"), None);

        // V2 latency ceilings
        assert_eq!(b.iommu_map_us_max, 20);
        assert_eq!(b.restricted_enter_us_max, 5);
        assert_eq!(b.wait_many_us_max, 5);
        assert_eq!(b.vm_compartment_restart_ms_max, 50);
    }

    #[test]
    fn parse_rejects_unknown_keys_and_zero_v2_budgets() {
        let bad_key = "[loc_ceilings]\nkernel_core = 3000\n[binary_size_bytes]\ntotal_v1_img_max = 2621440\nbogus = 1\n";
        assert!(Budgets::parse(bad_key).is_err());

        let zero_v2 = "[loc_ceilings]\nkernel_core = 3000\n[binary_size_bytes]\ntotal_v1_img_max = 2621440\nsvc_iommu_elf_max = 0\n";
        assert!(Budgets::parse(zero_v2).is_err());

        for zero_case in [
            "[loc_ceilings]\nkernel_core = 3000\nv2_arch_iommu_leaf = 0\n[binary_size_bytes]\ntotal_v1_img_max = 2621440\n",
            "[loc_ceilings]\nkernel_core = 3000\nv2_userspace_component = 0\n[binary_size_bytes]\ntotal_v1_img_max = 2621440\n",
            "[loc_ceilings]\nkernel_core = 3000\nmax_file_loc = 0\n[binary_size_bytes]\ntotal_v1_img_max = 2621440\n",
            "[loc_ceilings]\nkernel_core = 3000\n[binary_size_bytes]\ntotal_v1_img_max = 2621440\ndrv_host_driverkit_elf_max = 0\n",
            "[loc_ceilings]\nkernel_core = 3000\n[binary_size_bytes]\ntotal_v1_img_max = 2621440\ncompat_android_elf_max = 0\n",
        ] {
            assert!(Budgets::parse(zero_case).is_err());
        }
    }
}
