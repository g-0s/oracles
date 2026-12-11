#![deny(clippy::all)]

pub mod budgets;
pub mod elf;
pub mod lint;

pub use budgets::Budgets;
pub use elf::{inspect_elf, inspect_elf_bytes, validate_abi_meta, ElfReport};
pub use lint::{
    audit_workspace, check_zero_unsafe_crate, is_zero_unsafe_policy_crate, AuditReport,
    CrateMetrics, ZERO_UNSAFE_POLICY_CRATES,
};

/// The 6 mandatory locked oracles defined in RFC-0001 Section 11.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockedOracle {
    KernelReadTrap,
    WxEnforcement,
    ForgedCap,
    IpcDosImmunity,
    DriverCrashRecovery,
    OtaTrialRollback,
}

impl LockedOracle {
    pub const ALL: [Self; 6] = [
        Self::KernelReadTrap,
        Self::WxEnforcement,
        Self::ForgedCap,
        Self::IpcDosImmunity,
        Self::DriverCrashRecovery,
        Self::OtaTrialRollback,
    ];

    pub const fn name(self) -> &'static str {
        match self {
            Self::KernelReadTrap => "oracle_kernel_read_trap",
            Self::WxEnforcement => "oracle_wx_enforcement",
            Self::ForgedCap => "oracle_forged_cap",
            Self::IpcDosImmunity => "oracle_ipc_dos_immunity",
            Self::DriverCrashRecovery => "oracle_driver_crash_recovery",
            Self::OtaTrialRollback => "oracle_ota_trial_rollback",
        }
    }
}

#[derive(Clone, Debug)]
pub struct OracleResult {
    pub oracle: LockedOracle,
    pub passed: bool,
    pub cycles: u64,
    pub detail: String,
}

impl OracleResult {
    pub fn to_jsonl(&self) -> String {
        let status = if self.passed { "pass" } else { "fail" };
        format!(
            "{{\"event\":\"oracle\",\"name\":\"{}\",\"status\":\"{}\",\"cycles\":{},\"detail\":\"{}\"}}",
            self.oracle.name(),
            status,
            self.cycles,
            self.detail.replace('"', "'")
        )
    }
}
