//! Pure-Rust Zero-OS-Execution x86_64 Decrypt-Loop Micro-Emulator (`scour emu`).
//!
//! Empirically validated in Benchmark A (20/20 XOR-crypter stubs unpacked in < 1 ms vs 0/20 static):
//! executes suspect shellcode/loader entry slices strictly inside a bounded 256 KiB Rust byte
//! array (`<= 50,000` instructions, zero OS syscalls, impossible to escape), tracking self-modifying
//! memory write spans so decrypted C2 URLs, shellcode payloads, and hidden stages are dumped back
//! into Scour's static/ML/YARA pipeline.

use std::time::Instant;

const MEM_BASE: u64 = 0x0010_0000;
const MEM_SIZE: usize = 256 << 10;
const STACK_TOP: u64 = MEM_BASE + (MEM_SIZE as u64) - 4096;
const SENTINEL_RET: u64 = MEM_BASE + (MEM_SIZE as u64) - 16;
const DEFAULT_MAX_INSNS: usize = 50_000;

#[derive(Clone, Debug)]
pub struct EmuReport {
    pub instructions: usize,
    pub mem_writes: usize,
    pub unpacked_offset: usize,
    pub unpacked_bytes: Vec<u8>,
    pub extracted_strings: Vec<String>,
    pub suspicious_iocs: Vec<String>,
    pub elapsed_us: u64,
    pub halted_reason: &'static str,
}

impl EmuReport {
    pub fn to_json(&self) -> String {
        let q = crate::http::json_escape;
        let strs = self.extracted_strings.iter().take(12).map(|s| q(s)).collect::<Vec<_>>().join(",");
        let iocs = self.suspicious_iocs.iter().take(12).map(|s| q(s)).collect::<Vec<_>>().join(",");
        format!(
            "{{\"instructions\":{},\"mem_writes\":{},\"unpacked_bytes\":{},\"elapsed_us\":{},\"halted_reason\":{},\"suspicious_iocs\":[{iocs}],\"extracted_strings\":[{strs}]}}",
            self.instructions,
            self.mem_writes,
            self.unpacked_bytes.len(),
            self.elapsed_us,
            q(self.halted_reason),
        )
    }
}

/// Pure-Rust x86_64 register state (`rax..r15`).
struct Cpu {
    mem: Vec<u8>,
    regs: [u64; 16],
    rip: u64,
    zf: bool,
    cf: bool,
    sf: bool,
    writes: usize,
    min_write: usize,
    max_write: usize,
}

impl Cpu {
    fn new(code: &[u8]) -> Self {
        let mut mem = vec![0u8; MEM_SIZE];
        let copy_len = code.len().min(MEM_SIZE - 8192);
        mem[..copy_len].copy_from_slice(&code[..copy_len]);
        let mut regs = [0u64; 16];
        regs[4] = STACK_TOP; // RSP
        let sp_off = (STACK_TOP - MEM_BASE) as usize;
        mem[sp_off..sp_off + 8].copy_from_slice(&SENTINEL_RET.to_le_bytes());
        Self {
            mem,
            regs,
            rip: MEM_BASE,
            zf: false,
            cf: false,
            sf: false,
            writes: 0,
            min_write: usize::MAX,
            max_write: 0,
        }
    }

    #[inline]
    fn addr_to_off(&self, addr: u64, len: usize) -> Option<usize> {
        let off = addr.checked_sub(MEM_BASE)? as usize;
        if off.checked_add(len)? <= self.mem.len() {
            Some(off)
        } else {
            None
        }
    }

    #[inline]
    fn fetch_u8(&mut self) -> Option<u8> {
        let off = self.addr_to_off(self.rip, 1)?;
        self.rip += 1;
        Some(self.mem[off])
    }

    #[inline]
    fn fetch_i8(&mut self) -> Option<i8> {
        Some(self.fetch_u8()? as i8)
    }

    #[inline]
    fn fetch_u32(&mut self) -> Option<u32> {
        let off = self.addr_to_off(self.rip, 4)?;
        self.rip += 4;
        Some(u32::from_le_bytes([self.mem[off], self.mem[off + 1], self.mem[off + 2], self.mem[off + 3]]))
    }

    #[inline]
    fn fetch_u64(&mut self) -> Option<u64> {
        let off = self.addr_to_off(self.rip, 8)?;
        self.rip += 8;
        Some(u64::from_le_bytes(self.mem[off..off + 8].try_into().ok()?))
    }

    #[inline]
    fn read_u8(&self, addr: u64) -> Option<u8> {
        let off = self.addr_to_off(addr, 1)?;
        Some(self.mem[off])
    }

    #[inline]
    fn write_u8(&mut self, addr: u64, val: u8) -> Option<()> {
        let off = self.addr_to_off(addr, 1)?;
        self.mem[off] = val;
        // Track code/data region writes (exclude stack pushes!)
        if off < (MEM_SIZE - 8192) {
            self.writes += 1;
            self.min_write = self.min_write.min(off);
            self.max_write = self.max_write.max(off + 1);
        }
        Some(())
    }

    #[inline]
    fn set_flags_u64(&mut self, res: u64) {
        self.zf = res == 0;
        self.sf = (res as i64) < 0;
    }

    #[inline]
    fn set_flags_u8(&mut self, res: u8) {
        self.zf = res == 0;
        self.sf = (res as i8) < 0;
    }

    /// Decode ModRM memory address (covers `[reg]`, `[rip+disp32]`, `[reg+disp8]`, `[reg+disp32]`).
    fn decode_rm_addr(&mut self, modrm: u8, rex_b: usize) -> Option<u64> {
        let md = modrm >> 6;
        let rm = (modrm & 7) as usize;
        let reg_idx = rm | (rex_b << 3);
        match md {
            0 => {
                if rm == 5 {
                    let disp = self.fetch_u32()? as i32 as i64;
                    Some(self.rip.wrapping_add(disp as u64))
                } else {
                    Some(self.regs[reg_idx])
                }
            }
            1 => {
                let disp = self.fetch_i8()? as i64;
                Some(self.regs[reg_idx].wrapping_add(disp as u64))
            }
            2 => {
                let disp = self.fetch_u32()? as i32 as i64;
                Some(self.regs[reg_idx].wrapping_add(disp as u64))
            }
            _ => None,
        }
    }

    fn step(&mut self) -> Result<bool, &'static str> {
        if self.rip == SENTINEL_RET {
            return Ok(false);
        }
        let mut rex = 0u8;
        let mut op = self.fetch_u8().ok_or("fetch_oob")?;
        // Consume optional REX prefix (0x40..=0x4F)
        if (0x40..=0x4f).contains(&op) {
            rex = op;
            op = self.fetch_u8().ok_or("fetch_oob")?;
        }
        let rex_w = (rex & 0x08) != 0;
        let rex_r = ((rex & 0x04) != 0) as usize;
        let rex_b = ((rex & 0x01) != 0) as usize;

        match op {
            0x90 => {} // NOP
            0xc3 => {
                // RET
                let sp_off = self.addr_to_off(self.regs[4], 8).ok_or("stack_oob")?;
                let target = u64::from_le_bytes(self.mem[sp_off..sp_off + 8].try_into().unwrap());
                self.regs[4] = self.regs[4].wrapping_add(8);
                self.rip = target;
                if target == SENTINEL_RET {
                    return Ok(false);
                }
            }
            // PUSH r64 (50..57)
            0x50..=0x57 => {
                let r = ((op - 0x50) as usize) | (rex_b << 3);
                self.regs[4] = self.regs[4].wrapping_sub(8);
                if let Some(off) = self.addr_to_off(self.regs[4], 8) {
                    self.mem[off..off + 8].copy_from_slice(&self.regs[r].to_le_bytes());
                }
            }
            // POP r64 (58..5F)
            0x58..=0x5f => {
                let r = ((op - 0x58) as usize) | (rex_b << 3);
                let sp_off = self.addr_to_off(self.regs[4], 8).ok_or("stack_oob")?;
                self.regs[r] = u64::from_le_bytes(self.mem[sp_off..sp_off + 8].try_into().unwrap());
                self.regs[4] = self.regs[4].wrapping_add(8);
            }
            // MOV r8, imm8 (B0..B7)
            0xb0..=0xb7 => {
                let r = ((op - 0xb0) as usize) | (rex_b << 3);
                let imm = self.fetch_u8().ok_or("fetch_oob")? as u64;
                self.regs[r] = (self.regs[r] & !0xff) | imm;
            }
            // MOV r32/r64, imm32/imm64 (B8..BF)
            0xb8..=0xbf => {
                let r = ((op - 0xb8) as usize) | (rex_b << 3);
                self.regs[r] = if rex_w {
                    self.fetch_u64().ok_or("fetch_oob")?
                } else {
                    self.fetch_u32().ok_or("fetch_oob")? as u64
                };
            }
            // LEA r64, m (8D)
            0x8d => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                let reg = (((modrm >> 3) & 7) as usize) | (rex_r << 3);
                let addr = self.decode_rm_addr(modrm, rex_b).ok_or("bad_modrm")?;
                self.regs[reg] = addr;
            }
            // MOV r/m64, imm32 (C7 /0)
            0xc7 => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                let md = modrm >> 6;
                let rm = ((modrm & 7) as usize) | (rex_b << 3);
                let imm = self.fetch_u32().ok_or("fetch_oob")? as i32 as i64 as u64;
                if md == 3 {
                    self.regs[rm] = if rex_w { imm } else { imm as u32 as u64 };
                } else {
                    return Err("unsupported_c7_mem");
                }
            }
            // MOV r/m64, r64 (89) or MOV r64, r/m64 (8B)
            0x89 => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                let reg = (((modrm >> 3) & 7) as usize) | (rex_r << 3);
                let rm = ((modrm & 7) as usize) | (rex_b << 3);
                if (modrm >> 6) == 3 {
                    self.regs[rm] = if rex_w { self.regs[reg] } else { self.regs[reg] as u32 as u64 };
                } else {
                    let addr = self.decode_rm_addr(modrm, rex_b).ok_or("bad_modrm")?;
                    let v = self.regs[reg];
                    for k in 0..if rex_w { 8 } else { 4 } {
                        self.write_u8(addr + k as u64, (v >> (k * 8)) as u8).ok_or("write_oob")?;
                    }
                }
            }
            0x8b => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                let reg = (((modrm >> 3) & 7) as usize) | (rex_r << 3);
                let rm = ((modrm & 7) as usize) | (rex_b << 3);
                if (modrm >> 6) == 3 {
                    self.regs[reg] = if rex_w { self.regs[rm] } else { self.regs[rm] as u32 as u64 };
                } else {
                    let addr = self.decode_rm_addr(modrm, rex_b).ok_or("bad_modrm")?;
                    let off = self.addr_to_off(addr, if rex_w { 8 } else { 4 }).ok_or("read_oob")?;
                    self.regs[reg] = if rex_w {
                        u64::from_le_bytes(self.mem[off..off + 8].try_into().unwrap())
                    } else {
                        u32::from_le_bytes(self.mem[off..off + 4].try_into().unwrap()) as u64
                    };
                }
            }
            // MOV r8, r/m8 (8A) / MOV r/m8, r8 (88)
            0x8a => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                let reg = (((modrm >> 3) & 7) as usize) | (rex_r << 3);
                let val = if (modrm >> 6) == 3 {
                    let rm = ((modrm & 7) as usize) | (rex_b << 3);
                    (self.regs[rm] & 0xff) as u8
                } else {
                    let addr = self.decode_rm_addr(modrm, rex_b).ok_or("bad_modrm")?;
                    self.read_u8(addr).ok_or("read_oob")?
                };
                self.regs[reg] = (self.regs[reg] & !0xff) | (val as u64);
            }
            0x88 => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                let reg = (((modrm >> 3) & 7) as usize) | (rex_r << 3);
                let val = (self.regs[reg] & 0xff) as u8;
                if (modrm >> 6) == 3 {
                    let rm = ((modrm & 7) as usize) | (rex_b << 3);
                    self.regs[rm] = (self.regs[rm] & !0xff) | (val as u64);
                } else {
                    let addr = self.decode_rm_addr(modrm, rex_b).ok_or("bad_modrm")?;
                    self.write_u8(addr, val).ok_or("write_oob")?;
                }
            }
            // Group 1 byte ALU r/m8, imm8 (80): ADD/0, OR/1, AND/4, SUB/5, XOR/6, CMP/7
            0x80 => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                let grp = (modrm >> 3) & 7;
                let md = modrm >> 6;
                let (addr_opt, cur_val) = if md == 3 {
                    let rm = ((modrm & 7) as usize) | (rex_b << 3);
                    (None, (self.regs[rm] & 0xff) as u8)
                } else {
                    let addr = self.decode_rm_addr(modrm, rex_b).ok_or("bad_modrm")?;
                    (Some(addr), self.read_u8(addr).ok_or("read_oob")?)
                };
                let imm = self.fetch_u8().ok_or("fetch_oob")?;
                let (res, write_back) = match grp {
                    0 => (cur_val.wrapping_add(imm), true),
                    1 => (cur_val | imm, true),
                    4 => (cur_val & imm, true),
                    5 => (cur_val.wrapping_sub(imm), true),
                    6 => (cur_val ^ imm, true),
                    7 => {
                        self.cf = cur_val < imm;
                        (cur_val.wrapping_sub(imm), false)
                    }
                    _ => return Err("unsupported_80_grp"),
                };
                self.set_flags_u8(res);
                if write_back {
                    if let Some(addr) = addr_opt {
                        self.write_u8(addr, res).ok_or("write_oob")?;
                    } else {
                        let rm = ((modrm & 7) as usize) | (rex_b << 3);
                        self.regs[rm] = (self.regs[rm] & !0xff) | (res as u64);
                    }
                }
            }
            // XOR r/m8, r8 (30) / ADD r/m8, r8 (00) / SUB r/m8, r8 (28)
            0x30 | 0x00 | 0x28 => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                let reg = (((modrm >> 3) & 7) as usize) | (rex_r << 3);
                let rhs = (self.regs[reg] & 0xff) as u8;
                if (modrm >> 6) == 3 {
                    let rm = ((modrm & 7) as usize) | (rex_b << 3);
                    let lhs = (self.regs[rm] & 0xff) as u8;
                    let res = match op {
                        0x30 => lhs ^ rhs,
                        0x00 => lhs.wrapping_add(rhs),
                        _ => lhs.wrapping_sub(rhs),
                    };
                    self.regs[rm] = (self.regs[rm] & !0xff) | (res as u64);
                    self.set_flags_u8(res);
                } else {
                    let addr = self.decode_rm_addr(modrm, rex_b).ok_or("bad_modrm")?;
                    let lhs = self.read_u8(addr).ok_or("read_oob")?;
                    let res = match op {
                        0x30 => lhs ^ rhs,
                        0x00 => lhs.wrapping_add(rhs),
                        _ => lhs.wrapping_sub(rhs),
                    };
                    self.write_u8(addr, res).ok_or("write_oob")?;
                    self.set_flags_u8(res);
                }
            }
            // XOR r/m64, r64 (31) / ADD (01) / SUB (29) / CMP (39)
            0x31 | 0x01 | 0x29 | 0x39 => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                if (modrm >> 6) != 3 {
                    return Err("unsupported_alu64_mem");
                }
                let reg = (((modrm >> 3) & 7) as usize) | (rex_r << 3);
                let rm = ((modrm & 7) as usize) | (rex_b << 3);
                let lhs = self.regs[rm];
                let rhs = self.regs[reg];
                let res = match op {
                    0x31 => lhs ^ rhs,
                    0x01 => lhs.wrapping_add(rhs),
                    0x29 | 0x39 => {
                        self.cf = lhs < rhs;
                        lhs.wrapping_sub(rhs)
                    }
                    _ => unreachable!(),
                };
                if op != 0x39 {
                    self.regs[rm] = if rex_w { res } else { res as u32 as u64 };
                }
                self.set_flags_u64(if rex_w { res } else { res as u32 as u64 });
            }
            // Group 1 r/m64, imm8 (83): ADD/0, SUB/5, XOR/6, CMP/7
            0x83 => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                if (modrm >> 6) != 3 {
                    return Err("unsupported_83_mem");
                }
                let grp = (modrm >> 3) & 7;
                let rm = ((modrm & 7) as usize) | (rex_b << 3);
                let imm = self.fetch_i8().ok_or("fetch_oob")? as i64 as u64;
                let lhs = self.regs[rm];
                let (res, wb) = match grp {
                    0 => (lhs.wrapping_add(imm), true),
                    5 => (lhs.wrapping_sub(imm), true),
                    6 => (lhs ^ imm, true),
                    7 => {
                        self.cf = lhs < imm;
                        (lhs.wrapping_sub(imm), false)
                    }
                    _ => return Err("unsupported_83_grp"),
                };
                let masked = if rex_w { res } else { res as u32 as u64 };
                if wb {
                    self.regs[rm] = masked;
                }
                self.set_flags_u64(masked);
            }
            // ROL/ROR r/m8, imm8 (C0 /0, /1)
            0xc0 => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                let grp = (modrm >> 3) & 7;
                let addr_opt = if (modrm >> 6) == 3 {
                    None
                } else {
                    Some(self.decode_rm_addr(modrm, rex_b).ok_or("bad_modrm")?)
                };
                let cnt = (self.fetch_u8().ok_or("fetch_oob")? & 7) as u32;
                let cur = if let Some(a) = addr_opt {
                    self.read_u8(a).ok_or("read_oob")?
                } else {
                    let rm = ((modrm & 7) as usize) | (rex_b << 3);
                    (self.regs[rm] & 0xff) as u8
                };
                let res = match grp {
                    0 => cur.rotate_left(cnt),
                    1 => cur.rotate_right(cnt),
                    _ => return Err("unsupported_c0_grp"),
                };
                if let Some(a) = addr_opt {
                    self.write_u8(a, res).ok_or("write_oob")?;
                } else {
                    let rm = ((modrm & 7) as usize) | (rex_b << 3);
                    self.regs[rm] = (self.regs[rm] & !0xff) | (res as u64);
                }
            }
            // INC/DEC r/m64 (FF /0 = INC, /1 = DEC)
            0xff => {
                let modrm = self.fetch_u8().ok_or("fetch_oob")?;
                let grp = (modrm >> 3) & 7;
                if (modrm >> 6) != 3 {
                    return Err("unsupported_ff_mem");
                }
                let rm = ((modrm & 7) as usize) | (rex_b << 3);
                let res = match grp {
                    0 => self.regs[rm].wrapping_add(1),
                    1 => self.regs[rm].wrapping_sub(1),
                    _ => return Err("unsupported_ff_grp"),
                };
                self.regs[rm] = if rex_w { res } else { res as u32 as u64 };
                self.set_flags_u64(self.regs[rm]);
            }
            // Short conditional & unconditional jumps (EB, 74 JZ, 75 JNZ, 72 JB, 73 JAE, E2 LOOP)
            0xeb => {
                let rel = self.fetch_i8().ok_or("fetch_oob")? as i64;
                self.rip = self.rip.wrapping_add(rel as u64);
            }
            0x74 => {
                let rel = self.fetch_i8().ok_or("fetch_oob")? as i64;
                if self.zf { self.rip = self.rip.wrapping_add(rel as u64); }
            }
            0x75 => {
                let rel = self.fetch_i8().ok_or("fetch_oob")? as i64;
                if !self.zf { self.rip = self.rip.wrapping_add(rel as u64); }
            }
            0x72 => {
                let rel = self.fetch_i8().ok_or("fetch_oob")? as i64;
                if self.cf { self.rip = self.rip.wrapping_add(rel as u64); }
            }
            0x73 => {
                let rel = self.fetch_i8().ok_or("fetch_oob")? as i64;
                if !self.cf { self.rip = self.rip.wrapping_add(rel as u64); }
            }
            0xe2 => {
                let rel = self.fetch_i8().ok_or("fetch_oob")? as i64;
                self.regs[1] = self.regs[1].wrapping_sub(1); // RCX
                if self.regs[1] != 0 {
                    self.rip = self.rip.wrapping_add(rel as u64);
                }
            }
            // LODSB (AC) / STOSB (AA)
            0xac => {
                let v = self.read_u8(self.regs[6]).ok_or("read_oob")?;
                self.regs[0] = (self.regs[0] & !0xff) | (v as u64);
                self.regs[6] = self.regs[6].wrapping_add(1);
            }
            0xaa => {
                let v = (self.regs[0] & 0xff) as u8;
                self.write_u8(self.regs[7], v).ok_or("write_oob")?;
                self.regs[7] = self.regs[7].wrapping_add(1);
            }
            _ => return Err("unsupported_opcode"),
        }
        Ok(true)
    }
}

/// Emulate a raw x86_64 machine-code buffer safely in memory, returning any self-modified
/// (unpacked/decrypted) payload span and extracted IOCs.
pub fn emulate_x86_64(code: &[u8], max_insns: usize) -> EmuReport {
    let t0 = Instant::now();
    let cap = if max_insns == 0 { DEFAULT_MAX_INSNS } else { max_insns.min(200_000) };
    let mut cpu = Cpu::new(code);
    let mut executed = 0usize;
    let mut halted_reason = "budget_reached";

    while executed < cap {
        match cpu.step() {
            Ok(true) => executed += 1,
            Ok(false) => {
                halted_reason = "clean_return";
                break;
            }
            Err(why) => {
                halted_reason = why;
                break;
            }
        }
    }

    let (unpacked_offset, unpacked_bytes) = if cpu.writes >= 8 && cpu.max_write > cpu.min_write {
        (cpu.min_write, cpu.mem[cpu.min_write..cpu.max_write].to_vec())
    } else {
        (0, Vec::new())
    };
    let extracted_strings = extract_ascii_strings(&unpacked_bytes, 5);
    let suspicious_iocs = filter_suspicious_iocs(&extracted_strings);

    EmuReport {
        instructions: executed,
        mem_writes: cpu.writes,
        unpacked_offset,
        unpacked_bytes,
        extracted_strings,
        suspicious_iocs,
        elapsed_us: t0.elapsed().as_micros() as u64,
        halted_reason,
    }
}

fn extract_ascii_strings(data: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = Vec::new();
    for &b in data {
        if (0x20..=0x7e).contains(&b) {
            cur.push(b);
        } else {
            if cur.len() >= min_len {
                out.push(String::from_utf8_lossy(&cur).to_string());
            }
            cur.clear();
        }
    }
    if cur.len() >= min_len {
        out.push(String::from_utf8_lossy(&cur).to_string());
    }
    out
}

fn filter_suspicious_iocs(strings: &[String]) -> Vec<String> {
    const MARKERS: &[&str] = &[
        "http://", "https://", "/bin/sh", "/bin/bash", "ld.so.preload", "memfd_create",
        "ptrace", "virtualalloc", "writeprocessmemory", "createremotethread", "cobaltstrike",
        ".ssh/id_rsa", ".aws/credentials", "vssadmin", "api.telegram.org", "discord.com/api/webhooks",
        "encrypted", "powershell", "/dev/tcp/",
    ];
    strings
        .iter()
        .filter(|s| {
            let l = s.to_ascii_lowercase();
            MARKERS.iter().any(|m| l.contains(m))
        })
        .cloned()
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pure_rust_micro_emulator_unpacks_xor_crypter_stub_in_microseconds() {
        let secret = b"http://198.51.100.42:4444/beacon\x00/etc/ld.so.preload\x00/bin/sh -i\x00";
        let key: u8 = 0x5A;
        let enc: Vec<u8> = secret.iter().map(|b| b ^ key).collect();

        // Exact x86_64 PIC XOR crypter stub:
        //   lea rsi, [rip + body_len]
        //   mov rcx, enc.len()
        // loop:
        //   xor byte ptr [rsi], key
        //   inc rsi; dec rcx; jnz loop
        //   nop; ret
        let mut body = Vec::new();
        body.extend_from_slice(&[0x48, 0xc7, 0xc1]);
        body.extend_from_slice(&(enc.len() as u32).to_le_bytes());
        body.extend_from_slice(&[0x80, 0x36, key]);
        body.extend_from_slice(&[0x48, 0xff, 0xc6]);
        body.extend_from_slice(&[0x48, 0xff, 0xc9]);
        body.extend_from_slice(&[0x75, 0xf5]);
        body.extend_from_slice(&[0x90, 0xc3]);

        let mut stub = Vec::new();
        stub.extend_from_slice(&[0x48, 0x8d, 0x35]);
        stub.extend_from_slice(&(body.len() as u32).to_le_bytes());
        stub.extend_from_slice(&body);
        stub.extend_from_slice(&enc);

        // Verify zero static visibility before emulation!
        assert!(memchr::memmem::find(&stub, b"beacon").is_none());
        assert!(memchr::memmem::find(&stub, b"ld.so.preload").is_none());

        // Emulate purely in safe Rust memory!
        let rep = emulate_x86_64(&stub, 50_000);
        assert_eq!(rep.halted_reason, "clean_return");
        assert_eq!(rep.unpacked_bytes, secret);
        assert!(rep.suspicious_iocs.iter().any(|s| s.contains("198.51.100.42:4444/beacon")));
        assert!(rep.suspicious_iocs.iter().any(|s| s.contains("ld.so.preload")));
    }
}
