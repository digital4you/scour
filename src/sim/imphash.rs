//! PE import hash as ClamAV computes it (`sigtool --imp`, `.imp` signatures): the MD5 of the
//! imported functions as `library.function`, in import-table order, lower-case, joined by
//! commas, with the library extension stripped and ordinals of the well-known libraries
//! resolved to names; plus the length of that string, which ClamAV prints as the import table
//! size.
//!
//! Based on the commonly documented import-hash definition (Mandiant, "Tracking Malware with
//! Import Hashing", 2014) and the PE/COFF specification. Where ClamAV 1.5.4 deviates or the
//! definition is silent, the rules below were found by black-box comparison with
//! `sigtool --imp` on generated PE files (ClamAV's source was not consulted):
//! - the import directory must have a non-zero address and size and lie inside the file;
//!   descriptors are read while `20 * (i + 1) < size`, up to the first one without a name;
//! - a library name that does not map into the file makes the whole hash fail; it is read up
//!   to 256 bytes and stripped at its first `.` when `dll`, `ocx` or `sys` follows it (any
//!   case, prefix comparison: `a.dll.mui` becomes `a`, `a.b.dll` stays);
//! - thunks come from the import lookup table, or from the address table when the lookup table
//!   address is 0 or does not map; when neither maps, or a thunk runs past the end of the file,
//!   the hash fails;
//! - ordinals keep their low 16 bits; for libraries whose name starts with `ws2_32.dll`,
//!   `wsock32.dll` (both with the ws2_32 table) or `oleaut32.dll` they become the Windows
//!   export names, otherwise `ordN`;
//! - section raw data starts at its file offset rounded down to 512 (as the Windows loader);
//!   anything but the PE32+ optional-header magic is read as PE32;
//! - a name whose address is in no section counts as an empty name; a name that starts less
//!   than 256 bytes before the end of the file (or past it) is left out; names are cut at 256 bytes; a name with
//!   a byte other than `A-Z a-z 0-9 _ .` makes the whole hash fail (C++ decorated names too);
//! - a table that yields no function at all gives the MD5 of the empty string, size 0.

use md5::{Digest, Md5};

/// Longest library or function name used (longer ones are cut).
const NAME_MAX: usize = 256;
/// Work bounds for hostile files (ClamAV has none; no real import table comes close).
const MAX_DESCRIPTORS: usize = 16384;
const MAX_FUNCTIONS: usize = 1 << 20;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ImpHash {
    pub md5: [u8; 16],
    /// Length of the hashed string (ClamAV's "import table size").
    pub size: u64,
}

impl ImpHash {
    pub fn hex(&self) -> String {
        crate::cvd::hex(&self.md5)
    }
}

struct Pe<'a> {
    data: &'a [u8],
    hdr_size: u64,
    /// (virtual address, raw size, raw offset)
    sections: Vec<(u64, u64, u64)>,
    pe64: bool,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o.checked_add(2)?)?.try_into().ok()?))
}

fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o.checked_add(4)?)?.try_into().ok()?))
}

fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o.checked_add(8)?)?.try_into().ok()?))
}

impl<'a> Pe<'a> {
    /// File offset of an RVA: inside the headers, or inside a section's raw data (the last
    /// matching section wins; raw data starts at its file offset rounded down to 512, as the
    /// Windows loader does). The offset can be past the end of a truncated file.
    fn map(&self, rva: u64) -> Option<u64> {
        if rva < self.hdr_size {
            return Some(rva);
        }
        let &(va, _, raw) = self.sections.iter().rev().find(|&&(va, rsz, _)| rsz > 0 && va <= rva && rva - va < rsz)?;
        Some((raw & !0x1ff) + (rva - va))
    }

    /// [`Pe::map`], only when the offset is inside the file.
    fn offset(&self, rva: u64) -> Option<usize> {
        self.map(rva).filter(|&o| o < self.data.len() as u64).map(|o| o as usize)
    }
}

/// The import directory (RVA, size) and parsed headers, or `None` when `data` is not a PE file
/// with sections and an import directory entry.
fn parse(data: &[u8]) -> Option<(Pe<'_>, u64, u64)> {
    if data.get(..2)? != b"MZ" {
        return None;
    }
    let pe = u32_at(data, 0x3c)? as usize;
    if data.get(pe..pe.checked_add(4)?)? != b"PE\0\0" {
        return None;
    }
    let nsec = u16_at(data, pe + 6)? as usize;
    let opt_size = u16_at(data, pe + 20)? as usize;
    let opt = pe + 24;
    // Anything but the PE32+ magic is read as PE32.
    let pe64 = u16_at(data, opt)? == 0x20b;
    if nsec == 0 {
        return None;
    }
    let hdr_size = u32_at(data, opt + 60)? as u64;
    let (nrva_off, dd) = if pe64 { (opt + 108, opt + 112) } else { (opt + 92, opt + 96) };
    let nrva = u32_at(data, nrva_off)?;
    let sec_off = opt + opt_size;
    let mut sections = Vec::with_capacity(nsec);
    for i in 0..nsec {
        let s = sec_off + i * 40;
        let (va, rsz, raw) = (u32_at(data, s + 12)?, u32_at(data, s + 16)?, u32_at(data, s + 20)?);
        sections.push((va as u64, rsz as u64, raw as u64));
    }
    if nrva < 2 {
        return None;
    }
    let (rva, size) = (u32_at(data, dd + 8)? as u64, u32_at(data, dd + 12)? as u64);
    Some((Pe { data, hdr_size, sections, pe64 }, rva, size))
}

fn read_cstr(data: &[u8], off: usize) -> &[u8] {
    let s = &data[off..data.len().min(off + NAME_MAX)];
    match memchr::memchr(0, s) {
        Some(n) => &s[..n],
        None => s,
    }
}

/// Length of the library name without its extension (see the module comment).
fn strip_ext(name: &[u8]) -> usize {
    if let Some(dot) = memchr::memchr(b'.', name) {
        let ext = &name[dot + 1..];
        if ext.len() >= 3 && [&b"dll"[..], b"ocx", b"sys"].iter().any(|e| ext[..3].eq_ignore_ascii_case(e)) {
            return dot;
        }
    }
    name.len()
}

fn ordinal_name(lib: &[u8], ord: u16) -> Option<&'static str> {
    let starts = |p: &[u8]| lib.len() >= p.len() && lib[..p.len()].eq_ignore_ascii_case(p);
    let table = if starts(b"ws2_32.dll") || starts(b"wsock32.dll") {
        WS2_32
    } else if starts(b"oleaut32.dll") {
        OLEAUT32
    } else {
        return None;
    };
    table.binary_search_by_key(&ord, |&(o, _)| o).ok().map(|i| table[i].1)
}

struct Sink {
    md5: Md5,
    size: u64,
}

impl Sink {
    fn push(&mut self, lib: &[u8], func: &[u8]) {
        if self.size > 0 {
            self.md5.update(b",");
            self.size += 1;
        }
        let mut buf = [0u8; 2 * NAME_MAX + 1];
        let n = lib.len() + 1 + func.len();
        buf[..lib.len()].copy_from_slice(lib);
        buf[lib.len()] = b'.';
        buf[lib.len() + 1..n].copy_from_slice(func);
        buf[..n].make_ascii_lowercase();
        self.md5.update(&buf[..n]);
        self.size += n as u64;
    }
}

/// The import hash of a PE file, `None` when `data` is not a PE file, has no import
/// directory, or ClamAV would not produce a hash for it.
pub fn imphash(data: &[u8]) -> Option<ImpHash> {
    let (pe, rva, size) = parse(data)?;
    if rva == 0 || size == 0 {
        return None;
    }
    let dir = pe.offset(rva)?;
    if dir as u64 + size > data.len() as u64 {
        return None;
    }
    let mut sink = Sink { md5: Md5::new(), size: 0 };
    let mut funcs = 0usize;
    let mut i = 0usize;
    while 20 * (i as u64 + 1) < size {
        if i >= MAX_DESCRIPTORS {
            return None;
        }
        let d = dir + 20 * i;
        i += 1;
        let (oft, name_rva, ft) = (u32_at(data, d)? as u64, u32_at(data, d + 12)? as u64, u32_at(data, d + 16)? as u64);
        if name_rva == 0 {
            break;
        }
        let lib_full = read_cstr(data, pe.offset(name_rva)?);
        let lib = &lib_full[..strip_ext(lib_full)];
        let mut t = match pe.offset(if oft != 0 { oft } else { ft }) {
            Some(o) => o,
            None => pe.offset(ft)?,
        };
        let step = if pe.pe64 { 8 } else { 4 };
        loop {
            let (v, ord) = if pe.pe64 {
                let v = u64_at(data, t)?;
                (v, v >> 63 == 1)
            } else {
                let v = u32_at(data, t)? as u64;
                (v, v >> 31 == 1)
            };
            if v == 0 {
                break;
            }
            t += step;
            funcs += 1;
            if funcs > MAX_FUNCTIONS {
                return None;
            }
            if ord {
                let o = v as u16;
                match ordinal_name(lib_full, o) {
                    Some(n) => sink.push(lib, n.as_bytes()),
                    None => sink.push(lib, format!("ord{o}").as_bytes()),
                }
                continue;
            }
            let name = match pe.map(v) {
                None => &b""[..],
                Some(o) => {
                    let start = o + 2;
                    if start + NAME_MAX as u64 > data.len() as u64 {
                        continue;
                    }
                    read_cstr(data, start as usize)
                }
            };
            if !name.iter().all(|&c| c.is_ascii_alphanumeric() || c == b'_' || c == b'.') {
                return None;
            }
            sink.push(lib, name);
        }
    }
    Some(ImpHash { md5: sink.md5.finalize().into(), size: sink.size })
}

/// Ordinal names of `ws2_32.dll` (also used for `wsock32.dll`) and `oleaut32.dll` that ClamAV
/// resolves, lower-case (Windows export ordinals; each entry confirmed against `sigtool --imp`).
const WS2_32: &[(u16, &str)] = &[
    (1, "accept"), (2, "bind"), (3, "closesocket"), (4, "connect"), (5, "getpeername"), (6, "getsockname"),
    (7, "getsockopt"), (8, "htonl"), (9, "htons"), (10, "ioctlsocket"), (11, "inet_addr"), (12, "inet_ntoa"),
    (13, "listen"), (14, "ntohl"), (15, "ntohs"), (16, "recv"), (17, "recvfrom"), (18, "select"),
    (19, "send"), (20, "sendto"), (21, "setsockopt"), (22, "shutdown"), (23, "socket"), (24, "getaddrinfow"),
    (25, "getnameinfow"), (26, "wsapsetpostroutine"), (27, "freeaddrinfow"),
    (28, "wpucompleteoverlappedrequest"), (29, "wsaaccept"), (30, "wsaaddresstostringa"),
    (31, "wsaaddresstostringw"), (32, "wsacloseevent"), (33, "wsaconnect"), (34, "wsacreateevent"),
    (35, "wsaduplicatesocketa"), (36, "wsaduplicatesocketw"), (37, "wsaenumnamespaceprovidersa"),
    (38, "wsaenumnamespaceprovidersw"), (39, "wsaenumnetworkevents"), (40, "wsaenumprotocolsa"),
    (41, "wsaenumprotocolsw"), (42, "wsaeventselect"), (43, "wsagetoverlappedresult"),
    (44, "wsagetqosbyname"), (45, "wsagetserviceclassinfoa"), (46, "wsagetserviceclassinfow"),
    (47, "wsagetserviceclassnamebyclassida"), (48, "wsagetserviceclassnamebyclassidw"), (49, "wsahtonl"),
    (50, "wsahtons"), (51, "gethostbyaddr"), (52, "gethostbyname"), (53, "getprotobyname"),
    (54, "getprotobynumber"), (55, "getservbyname"), (56, "getservbyport"), (57, "gethostname"),
    (58, "wsainstallserviceclassa"), (59, "wsainstallserviceclassw"), (60, "wsaioctl"), (61, "wsajoinleaf"),
    (62, "wsalookupservicebegina"), (63, "wsalookupservicebeginw"), (64, "wsalookupserviceend"),
    (65, "wsalookupservicenexta"), (66, "wsalookupservicenextw"), (67, "wsanspioctl"), (68, "wsantohl"),
    (69, "wsantohs"), (70, "wsaproviderconfigchange"), (71, "wsarecv"), (72, "wsarecvdisconnect"),
    (73, "wsarecvfrom"), (74, "wsaremoveserviceclass"), (75, "wsaresetevent"), (76, "wsasend"),
    (77, "wsasenddisconnect"), (78, "wsasendto"), (79, "wsasetevent"), (80, "wsasetservicea"),
    (81, "wsasetservicew"), (82, "wsasocketa"), (83, "wsasocketw"), (84, "wsastringtoaddressa"),
    (85, "wsastringtoaddressw"), (86, "wsawaitformultipleevents"), (87, "wscdeinstallprovider"),
    (88, "wscenablensprovider"), (89, "wscenumprotocols"), (90, "wscgetproviderpath"),
    (91, "wscinstallnamespace"), (92, "wscinstallprovider"), (93, "wscuninstallnamespace"),
    (94, "wscupdateprovider"), (95, "wscwritenamespaceorder"), (96, "wscwriteproviderorder"),
    (97, "freeaddrinfo"), (98, "getaddrinfo"), (99, "getnameinfo"), (101, "wsaasyncselect"),
    (102, "wsaasyncgethostbyaddr"), (103, "wsaasyncgethostbyname"), (104, "wsaasyncgetprotobynumber"),
    (105, "wsaasyncgetprotobyname"), (106, "wsaasyncgetservbyport"), (107, "wsaasyncgetservbyname"),
    (108, "wsacancelasyncrequest"), (109, "wsasetblockinghook"), (110, "wsaunhookblockinghook"),
    (111, "wsagetlasterror"), (112, "wsasetlasterror"), (113, "wsacancelblockingcall"),
    (114, "wsaisblocking"), (115, "wsastartup"), (116, "wsacleanup"), (151, "__wsafdisset"), (500, "wep"),
];

const OLEAUT32: &[(u16, &str)] = &[
    (2, "sysallocstring"), (3, "sysreallocstring"), (4, "sysallocstringlen"), (5, "sysreallocstringlen"),
    (6, "sysfreestring"), (7, "sysstringlen"), (8, "variantinit"), (9, "variantclear"), (10, "variantcopy"),
    (11, "variantcopyind"), (12, "variantchangetype"), (13, "varianttimetodosdatetime"),
    (14, "dosdatetimetovarianttime"), (15, "safearraycreate"), (16, "safearraydestroy"),
    (17, "safearraygetdim"), (18, "safearraygetelemsize"), (19, "safearraygetubound"),
    (20, "safearraygetlbound"), (21, "safearraylock"), (22, "safearrayunlock"), (23, "safearrayaccessdata"),
    (24, "safearrayunaccessdata"), (25, "safearraygetelement"), (26, "safearrayputelement"),
    (27, "safearraycopy"), (28, "dispgetparam"), (29, "dispgetidsofnames"), (30, "dispinvoke"),
    (31, "createdisptypeinfo"), (32, "createstddispatch"), (33, "registeractiveobject"),
    (34, "revokeactiveobject"), (35, "getactiveobject"), (36, "safearrayallocdescriptor"),
    (37, "safearrayallocdata"), (38, "safearraydestroydescriptor"), (39, "safearraydestroydata"),
    (40, "safearrayredim"), (41, "safearrayallocdescriptorex"), (42, "safearraycreateex"),
    (43, "safearraycreatevectorex"), (44, "safearraysetrecordinfo"), (45, "safearraygetrecordinfo"),
    (46, "varparsenumfromstr"), (47, "varnumfromparsenum"), (48, "vari2fromui1"), (49, "vari2fromi4"),
    (50, "vari2fromr4"), (51, "vari2fromr8"), (52, "vari2fromcy"), (53, "vari2fromdate"),
    (54, "vari2fromstr"), (55, "vari2fromdisp"), (56, "vari2frombool"), (57, "safearraysetiid"),
    (58, "vari4fromui1"), (59, "vari4fromi2"), (60, "vari4fromr4"), (61, "vari4fromr8"), (62, "vari4fromcy"),
    (63, "vari4fromdate"), (64, "vari4fromstr"), (65, "vari4fromdisp"), (66, "vari4frombool"),
    (67, "safearraygetiid"), (68, "varr4fromui1"), (69, "varr4fromi2"), (70, "varr4fromi4"),
    (71, "varr4fromr8"), (72, "varr4fromcy"), (73, "varr4fromdate"), (74, "varr4fromstr"),
    (75, "varr4fromdisp"), (76, "varr4frombool"), (77, "safearraygetvartype"), (78, "varr8fromui1"),
    (79, "varr8fromi2"), (80, "varr8fromi4"), (81, "varr8fromr4"), (82, "varr8fromcy"), (83, "varr8fromdate"),
    (84, "varr8fromstr"), (85, "varr8fromdisp"), (86, "varr8frombool"), (87, "varformat"),
    (88, "vardatefromui1"), (89, "vardatefromi2"), (90, "vardatefromi4"), (91, "vardatefromr4"),
    (92, "vardatefromr8"), (93, "vardatefromcy"), (94, "vardatefromstr"), (95, "vardatefromdisp"),
    (96, "vardatefrombool"), (97, "varformatdatetime"), (98, "varcyfromui1"), (99, "varcyfromi2"),
    (100, "varcyfromi4"), (101, "varcyfromr4"), (102, "varcyfromr8"), (103, "varcyfromdate"),
    (104, "varcyfromstr"), (105, "varcyfromdisp"), (106, "varcyfrombool"), (107, "varformatnumber"),
    (108, "varbstrfromui1"), (109, "varbstrfromi2"), (110, "varbstrfromi4"), (111, "varbstrfromr4"),
    (112, "varbstrfromr8"), (113, "varbstrfromcy"), (114, "varbstrfromdate"), (115, "varbstrfromdisp"),
    (116, "varbstrfrombool"), (117, "varformatpercent"), (118, "varboolfromui1"), (119, "varboolfromi2"),
    (120, "varboolfromi4"), (121, "varboolfromr4"), (122, "varboolfromr8"), (123, "varboolfromdate"),
    (124, "varboolfromcy"), (125, "varboolfromstr"), (126, "varboolfromdisp"), (127, "varformatcurrency"),
    (128, "varweekdayname"), (129, "varmonthname"), (130, "varui1fromi2"), (131, "varui1fromi4"),
    (132, "varui1fromr4"), (133, "varui1fromr8"), (134, "varui1fromcy"), (135, "varui1fromdate"),
    (136, "varui1fromstr"), (137, "varui1fromdisp"), (138, "varui1frombool"), (139, "varformatfromtokens"),
    (140, "vartokenizeformatstring"), (141, "varadd"), (142, "varand"), (143, "vardiv"),
    (144, "dllcanunloadnow"), (145, "dllgetclassobject"), (146, "dispcallfunc"), (147, "variantchangetypeex"),
    (148, "safearrayptrofindex"), (149, "sysstringbytelen"), (150, "sysallocstringbytelen"),
    (151, "dllregisterserver"), (152, "vareqv"), (153, "varidiv"), (154, "varimp"), (155, "varmod"),
    (156, "varmul"), (157, "varor"), (158, "varpow"), (159, "varsub"), (160, "createtypelib"),
    (161, "loadtypelib"), (162, "loadregtypelib"), (163, "registertypelib"), (164, "querypathofregtypelib"),
    (165, "lhashvalofnamesys"), (166, "lhashvalofnamesysa"), (167, "varxor"), (168, "varabs"),
    (169, "varfix"), (170, "oabuildversion"), (171, "clearcustdata"), (172, "varint"), (173, "varneg"),
    (174, "varnot"), (175, "varround"), (176, "varcmp"), (177, "vardecadd"), (178, "vardecdiv"),
    (179, "vardecmul"), (180, "createtypelib2"), (181, "vardecsub"), (182, "vardecabs"),
    (183, "loadtypelibex"), (184, "systemtimetovarianttime"), (185, "varianttimetosystemtime"),
    (186, "unregistertypelib"), (187, "vardecfix"), (188, "vardecint"), (189, "vardecneg"),
    (190, "vardecfromui1"), (191, "vardecfromi2"), (192, "vardecfromi4"), (193, "vardecfromr4"),
    (194, "vardecfromr8"), (195, "vardecfromdate"), (196, "vardecfromcy"), (197, "vardecfromstr"),
    (198, "vardecfromdisp"), (199, "vardecfrombool"), (200, "geterrorinfo"), (201, "seterrorinfo"),
    (202, "createerrorinfo"), (203, "vardecround"), (204, "vardeccmp"), (205, "vari2fromi1"),
    (206, "vari2fromui2"), (207, "vari2fromui4"), (208, "vari2fromdec"), (209, "vari4fromi1"),
    (210, "vari4fromui2"), (211, "vari4fromui4"), (212, "vari4fromdec"), (213, "varr4fromi1"),
    (214, "varr4fromui2"), (215, "varr4fromui4"), (216, "varr4fromdec"), (217, "varr8fromi1"),
    (218, "varr8fromui2"), (219, "varr8fromui4"), (220, "varr8fromdec"), (221, "vardatefromi1"),
    (222, "vardatefromui2"), (223, "vardatefromui4"), (224, "vardatefromdec"), (225, "varcyfromi1"),
    (226, "varcyfromui2"), (227, "varcyfromui4"), (228, "varcyfromdec"), (229, "varbstrfromi1"),
    (230, "varbstrfromui2"), (231, "varbstrfromui4"), (232, "varbstrfromdec"), (233, "varboolfromi1"),
    (234, "varboolfromui2"), (235, "varboolfromui4"), (236, "varboolfromdec"), (237, "varui1fromi1"),
    (238, "varui1fromui2"), (239, "varui1fromui4"), (240, "varui1fromdec"), (241, "vardecfromi1"),
    (242, "vardecfromui2"), (243, "vardecfromui4"), (244, "vari1fromui1"), (245, "vari1fromi2"),
    (246, "vari1fromi4"), (247, "vari1fromr4"), (248, "vari1fromr8"), (249, "vari1fromdate"),
    (250, "vari1fromcy"), (251, "vari1fromstr"), (252, "vari1fromdisp"), (253, "vari1frombool"),
    (254, "vari1fromui2"), (255, "vari1fromui4"), (256, "vari1fromdec"), (257, "varui2fromui1"),
    (258, "varui2fromi2"), (259, "varui2fromi4"), (260, "varui2fromr4"), (261, "varui2fromr8"),
    (262, "varui2fromdate"), (263, "varui2fromcy"), (264, "varui2fromstr"), (265, "varui2fromdisp"),
    (266, "varui2frombool"), (267, "varui2fromi1"), (268, "varui2fromui4"), (269, "varui2fromdec"),
    (270, "varui4fromui1"), (271, "varui4fromi2"), (272, "varui4fromi4"), (273, "varui4fromr4"),
    (274, "varui4fromr8"), (275, "varui4fromdate"), (276, "varui4fromcy"), (277, "varui4fromstr"),
    (278, "varui4fromdisp"), (279, "varui4frombool"), (280, "varui4fromi1"), (281, "varui4fromui2"),
    (282, "varui4fromdec"), (283, "bstr_usersize"), (284, "bstr_usermarshal"), (285, "bstr_userunmarshal"),
    (286, "bstr_userfree"), (287, "variant_usersize"), (288, "variant_usermarshal"),
    (289, "variant_userunmarshal"), (290, "variant_userfree"), (291, "lpsafearray_usersize"),
    (292, "lpsafearray_usermarshal"), (293, "lpsafearray_userunmarshal"), (294, "lpsafearray_userfree"),
    (295, "lpsafearray_size"), (296, "lpsafearray_marshal"), (297, "lpsafearray_unmarshal"),
    (298, "vardeccmpr8"), (299, "varcyadd"), (300, "dllunregisterserver"), (301, "oacreatetypelib2"),
    (303, "varcymul"), (304, "varcymuli4"), (305, "varcysub"), (306, "varcyabs"), (307, "varcyfix"),
    (308, "varcyint"), (309, "varcyneg"), (310, "varcyround"), (311, "varcycmp"), (312, "varcycmpr8"),
    (313, "varbstrcat"), (314, "varbstrcmp"), (315, "varr8pow"), (316, "varr4cmpr8"), (317, "varr8round"),
    (318, "varcat"), (319, "vardatefromudateex"), (322, "getrecordinfofromguids"),
    (323, "getrecordinfofromtypeinfo"), (325, "setvarconversionlocalesetting"),
    (326, "getvarconversionlocalesetting"), (327, "setoanocache"), (329, "varcymuli8"),
    (330, "vardatefromudate"), (331, "varudatefromdate"), (332, "getaltmonthnames"), (333, "vari8fromui1"),
    (334, "vari8fromi2"), (335, "vari8fromr4"), (336, "vari8fromr8"), (337, "vari8fromcy"),
    (338, "vari8fromdate"), (339, "vari8fromstr"), (340, "vari8fromdisp"), (341, "vari8frombool"),
    (342, "vari8fromi1"), (343, "vari8fromui2"), (344, "vari8fromui4"), (345, "vari8fromdec"),
    (346, "vari2fromi8"), (347, "vari2fromui8"), (348, "vari4fromi8"), (349, "vari4fromui8"),
    (360, "varr4fromi8"), (361, "varr4fromui8"), (362, "varr8fromi8"), (363, "varr8fromui8"),
    (364, "vardatefromi8"), (365, "vardatefromui8"), (366, "varcyfromi8"), (367, "varcyfromui8"),
    (368, "varbstrfromi8"), (369, "varbstrfromui8"), (370, "varboolfromi8"), (371, "varboolfromui8"),
    (372, "varui1fromi8"), (373, "varui1fromui8"), (374, "vardecfromi8"), (375, "vardecfromui8"),
    (376, "vari1fromi8"), (377, "vari1fromui8"), (378, "varui2fromi8"), (379, "varui2fromui8"),
    (401, "oleloadpictureex"), (402, "oleloadpicturefileex"), (411, "safearraycreatevector"),
    (412, "safearraycopydata"), (413, "vectorfrombstr"), (414, "bstrfromvector"), (415, "oleicontocursor"),
    (416, "olecreatepropertyframeindirect"), (417, "olecreatepropertyframe"), (418, "oleloadpicture"),
    (419, "olecreatepictureindirect"), (420, "olecreatefontindirect"), (421, "oletranslatecolor"),
    (422, "oleloadpicturefile"), (423, "olesavepicturefile"), (424, "oleloadpicturepath"),
    (425, "varui4fromi8"), (426, "varui4fromui8"), (427, "vari8fromui8"), (428, "varui8fromi8"),
    (429, "varui8fromui1"), (430, "varui8fromi2"), (431, "varui8fromr4"), (432, "varui8fromr8"),
    (433, "varui8fromcy"), (434, "varui8fromdate"), (435, "varui8fromstr"), (436, "varui8fromdisp"),
    (437, "varui8frombool"), (438, "varui8fromi1"), (439, "varui8fromui2"), (440, "varui8fromui4"),
    (441, "varui8fromdec"), (442, "registertypelibforuser"), (443, "unregistertypelibforuser"),
];

// ============================================================================
// YARA `pe`, `dotnet`, and `elf` module helpers (bounds-checked, zero unsafe)
// ============================================================================

struct YaraPe<'a> {
    data: &'a [u8],
    pe64: bool,
    machine: u16,
    nsec: u16,
    timestamp: u32,
    chars: u16,
    subsystem: u16,
    hdr_size: u64,
    dd_off: usize,
    nrva: u32,
    /// (name_bytes_8, va, raw_size, raw_ptr)
    sections: Vec<([u8; 8], u64, u64, u64)>,
}

impl<'a> YaraPe<'a> {
    fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 0x40 || &data[..2] != b"MZ" {
            return None;
        }
        let pe = u32_at(data, 0x3c)? as usize;
        if data.get(pe..pe.checked_add(4)?)? != b"PE\0\0" || pe.checked_add(24)? > data.len() {
            return None;
        }
        let machine = u16_at(data, pe + 4)?;
        let nsec = u16_at(data, pe + 6)?;
        let timestamp = u32_at(data, pe + 8)?;
        let opt_size = u16_at(data, pe + 20)? as usize;
        let chars = u16_at(data, pe + 22)?;
        let opt = pe.checked_add(24)?;
        let opt_magic = u16_at(data, opt)?;
        let pe64 = match opt_magic {
            0x10b => false,
            0x20b => true,
            _ => return None,
        };
        let hdr_size = u32_at(data, opt + 60).unwrap_or(0) as u64;
        let subsystem = u16_at(data, opt + 68).unwrap_or(0);
        let (nrva_off, dd_off) = if pe64 { (opt + 108, opt + 112) } else { (opt + 92, opt + 96) };
        let nrva = u32_at(data, nrva_off).unwrap_or(0).min(16);
        let sec_off = opt.checked_add(opt_size)?;
        let nsec_cap = (nsec as usize).min(96);
        let mut sections = Vec::with_capacity(nsec_cap);
        for i in 0..nsec_cap {
            let Some(s) = sec_off.checked_add(i * 40) else { break };
            let Some(raw) = data.get(s..s.checked_add(40)?) else { break };
            let mut name = [0u8; 8];
            name.copy_from_slice(&raw[..8]);
            let va = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as u64;
            let rsz = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]) as u64;
            let rptr = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as u64;
            sections.push((name, va, rsz, rptr));
        }
        Some(Self { data, pe64, machine, nsec, timestamp, chars, subsystem, hdr_size, dd_off, nrva, sections })
    }

    fn data_dir(&self, idx: u32) -> Option<(u64, u64)> {
        if idx >= self.nrva {
            return None;
        }
        let o = self.dd_off.checked_add(idx as usize * 8)?;
        let rva = u32_at(self.data, o)? as u64;
        let sz = u32_at(self.data, o + 4)? as u64;
        (rva != 0 && sz != 0).then_some((rva, sz))
    }

    fn rva_to_off(&self, rva: u64) -> Option<usize> {
        let off = if rva < self.hdr_size && !self.sections.iter().any(|&(_, va, rsz, _)| rsz > 0 && va <= rva && rva - va < rsz) {
            rva
        } else {
            let &(_, va, _, raw) = self.sections.iter().find(|&&(_, va, rsz, _)| rsz > 0 && va <= rva && rva - va < rsz)?;
            (raw & !0x1ff).checked_add(rva - va)?
        };
        usize::try_from(off).ok().filter(|&o| o < self.data.len())
    }

    fn num_signatures(&self) -> i64 {
        let Some((cert_off, cert_sz)) = self.data_dir(4) else { return 0 };
        let Ok(mut pos) = usize::try_from(cert_off) else { return 0 };
        let Ok(sz) = usize::try_from(cert_sz) else { return 0 };
        let Some(end) = pos.checked_add(sz) else { return 0 };
        if end > self.data.len() {
            return 0;
        }
        let mut count = 0i64;
        for _ in 0..32 {
            if pos + 8 > end {
                break;
            }
            let len = u32_at(self.data, pos).unwrap_or(0) as usize;
            let ctype = u16_at(self.data, pos + 6).unwrap_or(0);
            if len < 8 || pos.saturating_add(len) > end {
                break;
            }
            // WIN_CERT_TYPE_PKCS_SIGNED_DATA = 2, DER SEQUENCE starts with 0x30
            if ctype == 2 && self.data.get(pos + 8) == Some(&0x30) {
                count += 1;
            }
            let step = (len + 7) & !7;
            if step == 0 || pos.saturating_add(step) <= pos {
                break;
            }
            pos = pos.saturating_add(step);
        }
        count
    }

    fn num_exports(&self) -> i64 {
        let Some((rva, _)) = self.data_dir(0) else { return 0 };
        let Some(off) = self.rva_to_off(rva) else { return 0 };
        let nf = u32_at(self.data, off + 20).unwrap_or(0);
        let nn = u32_at(self.data, off + 24).unwrap_or(0);
        i64::from(nf.max(nn).min(65536))
    }

    fn has_export(&self, want: &[u8]) -> bool {
        let Some((rva, _)) = self.data_dir(0) else { return false };
        let Some(off) = self.rva_to_off(rva) else { return false };
        let nn = (u32_at(self.data, off + 24).unwrap_or(0) as usize).min(65536);
        let Some(names_rva) = u32_at(self.data, off + 32).map(|v| v as u64) else { return false };
        let Some(names_off) = self.rva_to_off(names_rva) else { return false };
        for i in 0..nn {
            let Some(nrva) = u32_at(self.data, names_off + i * 4).map(|v| v as u64) else { break };
            let Some(noff) = self.rva_to_off(nrva) else { continue };
            let name = read_cstr(self.data, noff);
            if name == want {
                return true;
            }
        }
        false
    }

    fn has_import(&self, dll_lower: &[u8], fn_lower: &[u8]) -> bool {
        let Some((rva, size)) = self.data_dir(1) else { return false };
        let Some(dir) = self.rva_to_off(rva) else { return false };
        let max_desc = ((size / 20) as usize).min(512);
        let step = if self.pe64 { 8 } else { 4 };
        for i in 0..max_desc {
            let d = dir + i * 20;
            if d + 20 > self.data.len() {
                break;
            }
            let (Some(oft), Some(name_rva), Some(ft)) = (
                u32_at(self.data, d).map(|v| v as u64),
                u32_at(self.data, d + 12).map(|v| v as u64),
                u32_at(self.data, d + 16).map(|v| v as u64),
            ) else { break };
            if name_rva == 0 && oft == 0 && ft == 0 {
                break;
            }
            if name_rva == 0 {
                continue;
            }
            let Some(noff) = self.rva_to_off(name_rva) else { continue };
            let lib = read_cstr(self.data, noff);
            if !lib.eq_ignore_ascii_case(dll_lower) {
                continue;
            }
            if fn_lower.is_empty() {
                return true;
            }
            let Some(mut t) = self.rva_to_off(if oft != 0 { oft } else { ft }).or_else(|| self.rva_to_off(ft)) else { continue };
            for _ in 0..65536 {
                let (v, ord) = if self.pe64 {
                    let Some(v) = u64_at(self.data, t) else { break };
                    (v, v >> 63 == 1)
                } else {
                    let Some(v) = u32_at(self.data, t).map(|x| x as u64) else { break };
                    (v, v >> 31 == 1)
                };
                if v == 0 {
                    break;
                }
                t += step;
                if ord {
                    let o = v as u16;
                    if let Some(n) = ordinal_name(lib, o) {
                        if n.as_bytes().eq_ignore_ascii_case(fn_lower) {
                            return true;
                        }
                    }
                    continue;
                }
                let Some(foff) = self.rva_to_off(v) else { continue };
                if foff + 2 >= self.data.len() {
                    continue;
                }
                let fname = read_cstr(self.data, foff + 2);
                if fname.eq_ignore_ascii_case(fn_lower) {
                    return true;
                }
            }
        }
        false
    }

    fn yara_imphash(&self) -> Option<[u8; 16]> {
        let (rva, size) = self.data_dir(1)?;
        let dir = self.rva_to_off(rva)?;
        let max_desc = ((size / 20) as usize).min(1024);
        let step = if self.pe64 { 8 } else { 4 };
        let mut sink = Sink { md5: Md5::new(), size: 0 };
        let mut funcs = 0usize;
        for i in 0..max_desc {
            let d = dir + i * 20;
            if d + 20 > self.data.len() {
                break;
            }
            let oft = u32_at(self.data, d)? as u64;
            let name_rva = u32_at(self.data, d + 12)? as u64;
            let ft = u32_at(self.data, d + 16)? as u64;
            if name_rva == 0 && oft == 0 && ft == 0 {
                break;
            }
            if name_rva == 0 {
                continue;
            }
            let Some(noff) = self.rva_to_off(name_rva) else { continue };
            let lib_full = read_cstr(self.data, noff);
            // YARA strips trailing .dll / .ocx / .sys at the last dot (case-insensitive)
            let lib = if let Some(dot) = lib_full.iter().rposition(|&b| b == b'.') {
                let ext = &lib_full[dot + 1..];
                if ext.eq_ignore_ascii_case(b"dll") || ext.eq_ignore_ascii_case(b"ocx") || ext.eq_ignore_ascii_case(b"sys") {
                    &lib_full[..dot]
                } else {
                    lib_full
                }
            } else {
                lib_full
            };
            let Some(mut t) = self.rva_to_off(if oft != 0 { oft } else { ft }).or_else(|| self.rva_to_off(ft)) else { continue };
            loop {
                let (v, ord) = if self.pe64 {
                    let Some(v) = u64_at(self.data, t) else { break };
                    (v, v >> 63 == 1)
                } else {
                    let Some(v) = u32_at(self.data, t).map(|x| x as u64) else { break };
                    (v, v >> 31 == 1)
                };
                if v == 0 {
                    break;
                }
                t += step;
                funcs += 1;
                if funcs > 65536 {
                    return None;
                }
                if ord {
                    let o = v as u16;
                    match ordinal_name(lib_full, o) {
                        Some(n) => sink.push(lib, n.as_bytes()),
                        None => sink.push(lib, format!("ord{o}").as_bytes()),
                    }
                } else {
                    let Some(foff) = self.rva_to_off(v) else { continue };
                    if foff + 2 >= self.data.len() {
                        continue;
                    }
                    let fname = read_cstr(self.data, foff + 2);
                    if !fname.is_empty() {
                        sink.push(lib, fname);
                    }
                }
            }
        }
        if sink.size == 0 {
            return None;
        }
        Some(sink.md5.finalize().into())
    }

    fn is_dotnet(&self) -> bool {
        let Some((rva, size)) = self.data_dir(14) else { return false };
        if size < 0x48 {
            return false;
        }
        let Some(off) = self.rva_to_off(rva) else { return false };
        let cb = u32_at(self.data, off).unwrap_or(0);
        if cb < 0x48 {
            return false;
        }
        let meta_rva = u32_at(self.data, off + 8).unwrap_or(0) as u64;
        let meta_sz = u32_at(self.data, off + 12).unwrap_or(0);
        if meta_rva == 0 || meta_sz < 16 {
            return false;
        }
        let Some(moff) = self.rva_to_off(meta_rva) else { return false };
        self.data.get(moff..moff + 4) == Some(b"BSJB")
    }
}

pub fn yara_pe_prop(data: &[u8], prop: u8) -> Option<i64> {
    use crate::db::*;
    let Some(pe) = YaraPe::parse(data) else {
        return if prop == PE_PROP_IS_PE { Some(0) } else { None };
    };
    Some(match prop {
        PE_PROP_IS_PE => 1,
        PE_PROP_IS_DLL => i64::from((pe.chars & 0x2000) != 0),
        PE_PROP_IS_32 => i64::from(!pe.pe64),
        PE_PROP_IS_64 => i64::from(pe.pe64),
        PE_PROP_NUM_SECTIONS => i64::from(pe.nsec),
        PE_PROP_NUM_EXPORTS => pe.num_exports(),
        PE_PROP_NUM_SIGS => pe.num_signatures(),
        PE_PROP_CHARS => i64::from(pe.chars),
        PE_PROP_TIMESTAMP => i64::from(pe.timestamp),
        PE_PROP_MACHINE => i64::from(pe.machine),
        PE_PROP_SUBSYSTEM => i64::from(pe.subsystem),
        _ => return None,
    })
}

pub fn yara_pe_imphash(data: &[u8]) -> Option<[u8; 16]> {
    YaraPe::parse(data)?.yara_imphash()
}

pub fn yara_pe_imports(data: &[u8], dll_lower: &[u8], fn_lower: &[u8]) -> Option<bool> {
    Some(YaraPe::parse(data)?.has_import(dll_lower, fn_lower))
}

pub fn yara_pe_exports(data: &[u8], fn_exact: &[u8]) -> Option<bool> {
    Some(YaraPe::parse(data)?.has_export(fn_exact))
}

pub fn yara_pe_sec_idx(data: &[u8], want: &[u8]) -> Option<i64> {
    let pe = YaraPe::parse(data)?;
    for (idx, (raw_name, _, _, _)) in pe.sections.iter().enumerate() {
        let len = raw_name.iter().position(|&b| b == 0).unwrap_or(8);
        if &raw_name[..len] == want {
            return Some(idx as i64);
        }
    }
    None
}

pub fn yara_dotnet_is(data: &[u8]) -> Option<bool> {
    Some(YaraPe::parse(data)?.is_dotnet())
}

pub fn yara_elf_prop(data: &[u8], prop: u8) -> Option<i64> {
    use crate::db::*;
    if data.len() < 64 || !data.starts_with(b"\x7fELF") {
        return None;
    }
    let cls = data[4];
    let ei_data = data[5];
    if !matches!(cls, 1 | 2) || !matches!(ei_data, 1 | 2) {
        return None;
    }
    let be = ei_data == 2;
    let rd16 = |o: usize| -> Option<u16> {
        let s = data.get(o..o + 2)?;
        Some(if be { u16::from_be_bytes([s[0], s[1]]) } else { u16::from_le_bytes([s[0], s[1]]) })
    };
    Some(match prop {
        ELF_PROP_TYPE => i64::from(rd16(16)?),
        ELF_PROP_MACHINE => i64::from(rd16(18)?),
        ELF_PROP_NUM_SEGMENTS => i64::from(rd16(if cls == 1 { 44 } else { 56 })?),
        ELF_PROP_NUM_SECTIONS => i64::from(rd16(if cls == 1 { 48 } else { 60 })?),
        _ => return None,
    })
}
