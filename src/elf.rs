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
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

fn read_u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

fn read_u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

pub fn inspect_elf(
    path: &Path,
    max_bytes: usize,
    forbid_core_fmt: bool,
) -> Result<ElfReport, String> {
    let data = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    if data.len() > max_bytes {
        return Err(format!(
            "{}: size {} exceeds ceiling {} bytes",
            path.display(),
            data.len(),
            max_bytes
        ));
    }
    if data.len() < 64 || &data[0..4] != b"\x7FELF" || data[4] != 2 || data[5] != 1 {
        return Err(format!(
            "{}: not a valid little-endian ELF64 binary",
            path.display()
        ));
    }

    let shoff = read_u64_le(&data, 40).ok_or("truncated ELF shoff")? as usize;
    let shentsize = read_u16_le(&data, 58).ok_or("truncated ELF shentsize")? as usize;
    let shnum = read_u16_le(&data, 60).ok_or("truncated ELF shnum")? as usize;
    let shstrndx = read_u16_le(&data, 62).ok_or("truncated ELF shstrndx")? as usize;

    if shentsize < 64 || shstrndx >= shnum {
        return Err(format!("{}: invalid section header table", path.display()));
    }
    let shstr_hdr = shoff + shstrndx * shentsize;
    let shstr_off = read_u64_le(&data, shstr_hdr + 24).ok_or("truncated shstrtab")? as usize;
    let shstr_size = read_u64_le(&data, shstr_hdr + 32).ok_or("truncated shstrtab size")? as usize;
    let shstr = data
        .get(shstr_off..shstr_off + shstr_size)
        .ok_or("out-of-bounds shstrtab")?;

    let mut meta_opt: Option<ComponentMeta> = None;
    for i in 0..shnum {
        let hdr = shoff + i * shentsize;
        let name_off = read_u32_le(&data, hdr).ok_or("truncated sh_name")? as usize;
        let sec_off = read_u64_le(&data, hdr + 24).ok_or("truncated sh_offset")? as usize;
        let sec_size = read_u64_le(&data, hdr + 32).ok_or("truncated sh_size")? as usize;
        let name = read_cstr(shstr, name_off);
        if name == ".g-0s.meta" {
            let sec = data
                .get(sec_off..sec_off + sec_size)
                .ok_or("out-of-bounds .g-0s.meta")?;
            if sec.len() < core::mem::size_of::<ComponentMeta>() {
                return Err(format!("{}: .g-0s.meta too small", path.display()));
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

    let meta = meta_opt.ok_or_else(|| format!("{}: missing .g-0s.meta section", path.display()))?;
    if meta.magic != META_MAGIC {
        return Err(format!("{}: invalid .g-0s.meta magic", path.display()));
    }
    if meta.abi_major != ABI_MAJOR || meta.abi_minor < ABI_MINOR {
        return Err(format!("{}: incompatible ABI version", path.display()));
    }
    if meta.abi_schema_hash != ABI_SCHEMA_HASH {
        return Err(format!(
            "{}: ABI schema hash mismatch (got {:#x}, expected {:#x})",
            path.display(),
            meta.abi_schema_hash,
            ABI_SCHEMA_HASH
        ));
    }

    let has_core_fmt = contains_subslice(&data, b"core::fmt::write")
        || contains_subslice(&data, b"fmt3num")
        || contains_subslice(&data, b"core3fmt5write");
    if forbid_core_fmt && has_core_fmt {
        return Err(format!(
            "{}: contains forbidden core::fmt formatting machinery",
            path.display()
        ));
    }

    Ok(ElfReport {
        path: path.display().to_string(),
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
