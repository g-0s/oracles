use g_0s_abi::{ComponentMeta, ABI_MAJOR, ABI_MINOR, ABI_SCHEMA_HASH, META_MAGIC};
use std::fs;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct ElfReport {
    pub path: String,
    pub size_bytes: usize,
    pub meta: ComponentMeta,
    pub has_core_fmt: bool,
}

fn read_u16_le(b: &[u8], off: usize) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s = b.get(off..end)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s = b.get(off..end)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let end = off.checked_add(8)?;
    let s = b.get(off..end)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub fn validate_abi_meta(meta: &ComponentMeta, label: &str) -> Result<(), String> {
    if meta.magic != META_MAGIC {
        return Err(format!("{label}: invalid .g-0s.meta magic"));
    }
    if meta.abi_major != ABI_MAJOR || ABI_MAJOR != 0 {
        return Err(format!(
            "{label}: incompatible ABI major version (got v{}.{}, expected v{}.x)",
            meta.abi_major, meta.abi_minor, ABI_MAJOR
        ));
    }
    if meta.abi_minor < ABI_MINOR || meta.abi_minor < 2 {
        return Err(format!(
            "{label}: stale ABI minor version (got v{}.{}, require >= v{}.{})",
            meta.abi_major, meta.abi_minor, ABI_MAJOR, ABI_MINOR
        ));
    }
    if meta.abi_schema_hash != ABI_SCHEMA_HASH {
        return Err(format!(
            "{label}: ABI schema hash mismatch (got {:#x}, expected {:#x})",
            meta.abi_schema_hash, ABI_SCHEMA_HASH
        ));
    }
    Ok(())
}

pub fn inspect_elf(
    path: &Path,
    max_bytes: usize,
    forbid_core_fmt: bool,
) -> Result<ElfReport, String> {
    let data = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    inspect_elf_bytes(
        &data,
        &path.display().to_string(),
        max_bytes,
        forbid_core_fmt,
    )
}

pub fn inspect_elf_bytes(
    data: &[u8],
    label: &str,
    max_bytes: usize,
    forbid_core_fmt: bool,
) -> Result<ElfReport, String> {
    if data.len() > max_bytes {
        return Err(format!(
            "{label}: size {} exceeds ceiling {} bytes",
            data.len(),
            max_bytes
        ));
    }
    if data.len() < 64 || &data[0..4] != b"\x7FELF" || data[4] != 2 || data[5] != 1 {
        return Err(format!("{label}: not a valid little-endian ELF64 binary"));
    }

    let shoff = read_u64_le(data, 40).ok_or("truncated ELF shoff")? as usize;
    let shentsize = read_u16_le(data, 58).ok_or("truncated ELF shentsize")? as usize;
    let shnum = read_u16_le(data, 60).ok_or("truncated ELF shnum")? as usize;
    let shstrndx = read_u16_le(data, 62).ok_or("truncated ELF shstrndx")? as usize;

    if shentsize < 64 || shstrndx >= shnum {
        return Err(format!("{label}: invalid section header table"));
    }
    let shstr_hdr = shstrndx
        .checked_mul(shentsize)
        .and_then(|off| shoff.checked_add(off))
        .ok_or("section header offset overflow")?;
    let shstr_off = read_u64_le(data, shstr_hdr + 24).ok_or("truncated shstrtab")? as usize;
    let shstr_size = read_u64_le(data, shstr_hdr + 32).ok_or("truncated shstrtab size")? as usize;
    let shstr_end = shstr_off
        .checked_add(shstr_size)
        .ok_or("shstrtab size overflow")?;
    let shstr = data
        .get(shstr_off..shstr_end)
        .ok_or("out-of-bounds shstrtab")?;

    let mut meta_opt: Option<ComponentMeta> = None;
    for i in 0..shnum {
        let hdr = i
            .checked_mul(shentsize)
            .and_then(|off| shoff.checked_add(off))
            .ok_or("section header index overflow")?;
        let name_off = read_u32_le(data, hdr).ok_or("truncated sh_name")? as usize;
        let sec_off = read_u64_le(data, hdr + 24).ok_or("truncated sh_offset")? as usize;
        let sec_size = read_u64_le(data, hdr + 32).ok_or("truncated sh_size")? as usize;
        let name = read_cstr(shstr, name_off);
        if name == ".g-0s.meta" {
            let sec_end = sec_off
                .checked_add(sec_size)
                .ok_or(".g-0s.meta size overflow")?;
            let sec = data
                .get(sec_off..sec_end)
                .ok_or("out-of-bounds .g-0s.meta")?;
            if sec.len() < core::mem::size_of::<ComponentMeta>() {
                return Err(format!("{label}: .g-0s.meta too small"));
            }
            let meta = ComponentMeta {
                magic: sec[0..8].try_into().map_err(|_| "bad magic slice")?,
                abi_major: read_u16_le(sec, 8).ok_or("bad abi_major")?,
                abi_minor: read_u16_le(sec, 10).ok_or("bad abi_minor")?,
                arch: read_u32_le(sec, 12).ok_or("bad arch")?,
                abi_schema_hash: read_u64_le(sec, 16).ok_or("bad abi_schema_hash")?,
                required_caps: read_u32_le(sec, 24).ok_or("bad required_caps")?,
                max_ram_pages: read_u32_le(sec, 28).ok_or("bad max_ram_pages")?,
            };
            meta_opt = Some(meta);
        }
    }

    let meta = meta_opt.ok_or_else(|| format!("{label}: missing .g-0s.meta section"))?;
    validate_abi_meta(&meta, label)?;

    let has_core_fmt = contains_subslice(data, b"core::fmt::write")
        || contains_subslice(data, b"fmt3num")
        || contains_subslice(data, b"core3fmt5write");
    if forbid_core_fmt && has_core_fmt {
        return Err(format!(
            "{label}: contains forbidden core::fmt formatting machinery"
        ));
    }

    Ok(ElfReport {
        path: label.to_string(),
        size_bytes: data.len(),
        meta,
        has_core_fmt,
    })
}

fn read_cstr(table: &[u8], start: usize) -> &str {
    if start >= table.len() {
        return "";
    }
    let slice = &table[start..];
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    core::str::from_utf8(&slice[..end]).unwrap_or("")
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

#[cfg(test)]
mod tests {
    use super::*;
    use g_0s_abi::ARCH_AARCH64;

    fn meta_to_bytes(meta: &ComponentMeta) -> Vec<u8> {
        let mut out = Vec::with_capacity(core::mem::size_of::<ComponentMeta>());
        out.extend_from_slice(&meta.magic);
        out.extend_from_slice(&meta.abi_major.to_le_bytes());
        out.extend_from_slice(&meta.abi_minor.to_le_bytes());
        out.extend_from_slice(&meta.arch.to_le_bytes());
        out.extend_from_slice(&meta.abi_schema_hash.to_le_bytes());
        out.extend_from_slice(&meta.required_caps.to_le_bytes());
        out.extend_from_slice(&meta.max_ram_pages.to_le_bytes());
        out
    }

    fn build_synthetic_elf(meta: ComponentMeta, extra_payload: &[u8]) -> Vec<u8> {
        let shstrtab = b"\0.shstrtab\0.g-0s.meta\0".to_vec();
        let meta_bytes = meta_to_bytes(&meta);

        let shstr_off = 64usize;
        let meta_off = shstr_off + shstrtab.len();
        let extra_off = meta_off + meta_bytes.len();
        let shoff = extra_off + extra_payload.len();

        let mut elf = vec![0u8; shoff + 3 * 64];
        elf[0..4].copy_from_slice(b"\x7FELF");
        elf[4] = 2; // ELFCLASS64
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1; // EV_CURRENT
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&3u16.to_le_bytes()); // e_shnum
        elf[62..64].copy_from_slice(&1u16.to_le_bytes()); // e_shstrndx

        elf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(&shstrtab);
        elf[meta_off..meta_off + meta_bytes.len()].copy_from_slice(&meta_bytes);
        elf[extra_off..extra_off + extra_payload.len()].copy_from_slice(extra_payload);

        // Section 1: .shstrtab (name offset 1)
        let s1 = shoff + 64;
        elf[s1..s1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[s1 + 24..s1 + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
        elf[s1 + 32..s1 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());

        // Section 2: .g-0s.meta (name offset 11)
        let s2 = shoff + 128;
        elf[s2..s2 + 4].copy_from_slice(&11u32.to_le_bytes());
        elf[s2 + 24..s2 + 32].copy_from_slice(&(meta_off as u64).to_le_bytes());
        elf[s2 + 32..s2 + 40].copy_from_slice(&(meta_bytes.len() as u64).to_le_bytes());

        elf
    }

    fn valid_v2_meta() -> ComponentMeta {
        ComponentMeta {
            magic: META_MAGIC,
            abi_major: ABI_MAJOR,
            abi_minor: ABI_MINOR,
            arch: ARCH_AARCH64,
            abi_schema_hash: ABI_SCHEMA_HASH,
            required_caps: 0x3,
            max_ram_pages: 64,
        }
    }

    #[test]
    fn elf_v0_3_metadata_passes_and_accepts_newer_minor() {
        assert_eq!(ABI_MINOR, 3);
        let elf = build_synthetic_elf(valid_v2_meta(), b"clean-payload");
        let rep = inspect_elf_bytes(&elf, "svc-iommu.elf", 131_072, true)
            .expect("valid v0.3 metadata must pass");
        assert_eq!(rep.meta.abi_major, 0);
        assert_eq!(rep.meta.abi_minor, ABI_MINOR);
        assert_eq!(rep.meta.abi_schema_hash, ABI_SCHEMA_HASH);
        assert!(!rep.has_core_fmt);

        let mut forward = valid_v2_meta();
        forward.abi_minor = ABI_MINOR + 1;
        let elf_fwd = build_synthetic_elf(forward, b"");
        assert!(inspect_elf_bytes(&elf_fwd, "svc-iommu-v04.elf", 131_072, true).is_ok());
    }

    #[test]
    fn elf_rejects_stale_abi_minor_bad_major_and_bad_schema_hash() {
        for (stale_minor, label, tag) in [(2u16, "v2.elf", "v0.2"), (1u16, "v1.elf", "v0.1")] {
            let mut stale = valid_v2_meta();
            stale.abi_minor = stale_minor;
            let err =
                inspect_elf_bytes(&build_synthetic_elf(stale, b""), label, 131_072, true)
                    .unwrap_err();
            assert!(err.contains("stale ABI minor version"), "unexpected: {err}");
            assert!(err.contains(tag), "unexpected: {err}");
        }

        let mut bad_major = valid_v2_meta();
        bad_major.abi_major = 1;
        let err = inspect_elf_bytes(
            &build_synthetic_elf(bad_major, b""),
            "badmaj.elf",
            131_072,
            true,
        )
        .unwrap_err();
        assert!(
            err.contains("incompatible ABI major version"),
            "unexpected: {err}"
        );

        let mut bad_hash = valid_v2_meta();
        bad_hash.abi_schema_hash ^= 0xDEAD_BEEF;
        let err = inspect_elf_bytes(
            &build_synthetic_elf(bad_hash, b""),
            "badhash.elf",
            131_072,
            true,
        )
        .unwrap_err();
        assert!(
            err.contains("ABI schema hash mismatch"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn elf_preserves_v1_size_and_core_fmt_gates() {
        let elf = build_synthetic_elf(valid_v2_meta(), b"core::fmt::write");
        let err_fmt = inspect_elf_bytes(&elf, "fmt.elf", 131_072, true).unwrap_err();
        assert!(
            err_fmt.contains("forbidden core::fmt"),
            "unexpected: {err_fmt}"
        );

        let err_size = inspect_elf_bytes(&elf, "tiny.elf", elf.len() - 1, false).unwrap_err();
        assert!(
            err_size.contains("exceeds ceiling"),
            "unexpected: {err_size}"
        );
    }
}
