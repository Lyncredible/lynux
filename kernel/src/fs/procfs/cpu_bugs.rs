//! /proc/cpuinfo's bugs line: Linux 7.0's cpu_set_bug_bits over its CPU
//! vulnerability tables and IA32_ARCH_CAPABILITIES, with the vendor
//! errata its init code adds, named and ordered as its X86_BUG bits.

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq)]
enum Vendor {
    Any,
    Intel,
    Amd,
    Hygon,
    Centaur,
    Zhaoxin,
    Nsc,
    Vortex,
    Other,
}

struct Vuln {
    vendor: Vendor,
    family: Option<u32>,
    model: Option<u32>,
    max_stepping: u32,
    /// INTEL_CPU_TYPE_ATOM parts only (hybrid cores).
    atom: bool,
    bits: u32,
}

// Whitelist bits.
const NO_SPECULATION: u32 = 1 << 0;
const NO_MELTDOWN: u32 = 1 << 1;
const NO_SSB: u32 = 1 << 2;
const NO_L1TF: u32 = 1 << 3;
const NO_MDS: u32 = 1 << 4;
const MSBDS_ONLY: u32 = 1 << 5;
const NO_SWAPGS: u32 = 1 << 6;
const NO_ITLB_MULTIHIT: u32 = 1 << 7;
const NO_SPECTRE_V2: u32 = 1 << 8;
const NO_MMIO: u32 = 1 << 9;
const NO_EIBRS_PBRSB: u32 = 1 << 10;
const NO_BHI: u32 = 1 << 11;
// Blacklist bits.
const SRBDS: u32 = 1 << 0;
const MMIO: u32 = 1 << 1;
const MMIO_SBDS: u32 = 1 << 2;
const RETBLEED: u32 = 1 << 3;
const SMT_RSB: u32 = 1 << 4;
const SRSO: u32 = 1 << 5;
const GDS: u32 = 1 << 6;
const RFDS: u32 = 1 << 7;
const ITS: u32 = 1 << 8;
const ITS_NATIVE_ONLY: u32 = 1 << 9;
const TSA: u32 = 1 << 10;
const VMSCAPE: u32 = 1 << 11;

// IA32_ARCH_CAPABILITIES bits.
const RDCL_NO: u64 = 1 << 0;
const IBRS_ALL: u64 = 1 << 1;
const RSBA: u64 = 1 << 2;
const SSB_NO: u64 = 1 << 4;
const MDS_NO: u64 = 1 << 5;
const PSCHANGE_MC_NO: u64 = 1 << 6;
const TSX_CTRL_MSR: u64 = 1 << 7;
const TAA_NO: u64 = 1 << 8;
const SBDR_SSDP_NO: u64 = 1 << 13;
const FBSDP_NO: u64 = 1 << 14;
const PSDP_NO: u64 = 1 << 15;
const PBRSB_NO: u64 = 1 << 24;
const GDS_NO: u64 = 1 << 26;
const RFDS_NO: u64 = 1 << 27;
const RFDS_CLEAR: u64 = 1 << 28;
const ITS_NO: u64 = 1 << 62;
const GDS_CTRL: u64 = 1 << 25;

// What /sys/devices/system/cpu/vulnerabilities also needs.
const HAS_IBPB: u32 = 1 << 0;
const HYPERVISOR: u32 = 1 << 1;
const HAS_VMX: u32 = 1 << 2;
const GDS_LOCKED: u32 = 1 << 3;
static CAP: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static MISC: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Linux's X86_BUG names by bit, words 0 and 1 (hidden ones empty).
const NAMES: [&str; 43] = [
    "f00f",
    "fdiv",
    "coma",
    "tlb_mmatch",
    "apic_c1e",
    "11ap",
    "fxsave_leak",
    "clflush_monitor",
    "sysret_ss_attrs",
    "",
    "null_seg",
    "swapgs_fence",
    "monitor",
    "amd_e400",
    "cpu_meltdown",
    "spectre_v1",
    "spectre_v2",
    "spec_store_bypass",
    "l1tf",
    "mds",
    "msbds_only",
    "swapgs",
    "taa",
    "itlb_multihit",
    "srbds",
    "mmio_stale_data",
    "",
    "retbleed",
    "eibrs_pbrsb",
    "smt_rsb",
    "gds",
    "tdx_pw_mce",
    "srso",
    "div0",
    "rfds",
    "bhi",
    "ibpb_no_ret",
    "spectre_v2_user",
    "old_microcode",
    "its",
    "its_native_only",
    "tsa",
    "vmscape",
];

/// Linux 7.0 cpu_vuln_whitelist, in its order (the first match counts).
const WHITELIST: &[Vuln] = &[
    Vuln {
        vendor: Vendor::Any,
        family: Some(4),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECULATION,
    },
    Vuln {
        vendor: Vendor::Centaur,
        family: Some(5),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECULATION,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(5),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECULATION,
    },
    Vuln {
        vendor: Vendor::Nsc,
        family: Some(5),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECULATION,
    },
    Vuln {
        vendor: Vendor::Vortex,
        family: Some(5),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECULATION,
    },
    Vuln {
        vendor: Vendor::Vortex,
        family: Some(6),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECULATION,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x8d),
        max_stepping: 0xf,
        atom: false,
        bits: NO_MMIO,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x8c),
        max_stepping: 0xf,
        atom: false,
        bits: NO_MMIO,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x97),
        max_stepping: 0xf,
        atom: false,
        bits: NO_MMIO,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x9a),
        max_stepping: 0xf,
        atom: false,
        bits: NO_MMIO,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x36),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECULATION | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x35),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECULATION | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x27),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECULATION | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x1c),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECULATION | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x26),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECULATION | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x37),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x4d),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x4a),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x4c),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x57),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x85),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SSB | NO_L1TF | MSBDS_ONLY | NO_SWAPGS | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x0e),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SSB,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x5a),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SSB | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT | MSBDS_ONLY,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x75),
        max_stepping: 0xf,
        atom: false,
        bits: NO_SSB | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x5c),
        max_stepping: 0xf,
        atom: false,
        bits: NO_MDS | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x5f),
        max_stepping: 0xf,
        atom: false,
        bits: NO_MDS | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x7a),
        max_stepping: 0xf,
        atom: false,
        bits: NO_MDS | NO_L1TF | NO_SWAPGS | NO_ITLB_MULTIHIT | NO_MMIO | NO_EIBRS_PBRSB,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x96),
        max_stepping: 0xf,
        atom: false,
        bits: NO_EIBRS_PBRSB,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x9c),
        max_stepping: 0xf,
        atom: false,
        bits: NO_EIBRS_PBRSB,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x86),
        max_stepping: 0xf,
        atom: false,
        bits: NO_ITLB_MULTIHIT | NO_EIBRS_PBRSB,
    },
    Vuln {
        vendor: Vendor::Amd,
        family: Some(0x0f),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_MELTDOWN
            | NO_SSB
            | NO_L1TF
            | NO_MDS
            | NO_SWAPGS
            | NO_ITLB_MULTIHIT
            | NO_MMIO
            | NO_BHI,
    },
    Vuln {
        vendor: Vendor::Amd,
        family: Some(0x10),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_MELTDOWN
            | NO_SSB
            | NO_L1TF
            | NO_MDS
            | NO_SWAPGS
            | NO_ITLB_MULTIHIT
            | NO_MMIO
            | NO_BHI,
    },
    Vuln {
        vendor: Vendor::Amd,
        family: Some(0x11),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_MELTDOWN
            | NO_SSB
            | NO_L1TF
            | NO_MDS
            | NO_SWAPGS
            | NO_ITLB_MULTIHIT
            | NO_MMIO
            | NO_BHI,
    },
    Vuln {
        vendor: Vendor::Amd,
        family: Some(0x12),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_MELTDOWN
            | NO_SSB
            | NO_L1TF
            | NO_MDS
            | NO_SWAPGS
            | NO_ITLB_MULTIHIT
            | NO_MMIO
            | NO_BHI,
    },
    Vuln {
        vendor: Vendor::Amd,
        family: None,
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_MELTDOWN
            | NO_L1TF
            | NO_MDS
            | NO_SWAPGS
            | NO_ITLB_MULTIHIT
            | NO_MMIO
            | NO_EIBRS_PBRSB
            | NO_BHI,
    },
    Vuln {
        vendor: Vendor::Hygon,
        family: None,
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_MELTDOWN
            | NO_L1TF
            | NO_MDS
            | NO_SWAPGS
            | NO_ITLB_MULTIHIT
            | NO_MMIO
            | NO_EIBRS_PBRSB
            | NO_BHI,
    },
    Vuln {
        vendor: Vendor::Centaur,
        family: Some(7),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECTRE_V2 | NO_SWAPGS | NO_MMIO | NO_BHI,
    },
    Vuln {
        vendor: Vendor::Zhaoxin,
        family: Some(7),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: NO_SPECTRE_V2 | NO_SWAPGS | NO_MMIO | NO_BHI,
    },
];
/// Linux 7.0 cpu_vuln_blacklist, in its order (the first match counts).
const BLACKLIST: &[Vuln] = &[
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x2d),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x2a),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x3e),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x3a),
        max_stepping: 0xf,
        atom: false,
        bits: SRBDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x3c),
        max_stepping: 0xf,
        atom: false,
        bits: SRBDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x45),
        max_stepping: 0xf,
        atom: false,
        bits: SRBDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x46),
        max_stepping: 0xf,
        atom: false,
        bits: SRBDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x3f),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x56),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x4f),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x47),
        max_stepping: 0xf,
        atom: false,
        bits: SRBDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x3d),
        max_stepping: 0xf,
        atom: false,
        bits: SRBDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x55),
        max_stepping: 0x5,
        atom: false,
        bits: MMIO | RETBLEED | GDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x55),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | RETBLEED | GDS | ITS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x4e),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | RETBLEED | GDS | SRBDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x5e),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | RETBLEED | GDS | SRBDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x8e),
        max_stepping: 0xb,
        atom: false,
        bits: MMIO | RETBLEED | GDS | SRBDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x8e),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | RETBLEED | GDS | SRBDS | ITS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x9e),
        max_stepping: 0xc,
        atom: false,
        bits: MMIO | RETBLEED | GDS | SRBDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x9e),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | RETBLEED | GDS | SRBDS | ITS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x66),
        max_stepping: 0xf,
        atom: false,
        bits: RETBLEED | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x7e),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | MMIO_SBDS | RETBLEED | GDS | ITS | ITS_NATIVE_ONLY,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x6c),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | GDS | ITS | ITS_NATIVE_ONLY,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x6a),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | GDS | ITS | ITS_NATIVE_ONLY,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xa5),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | MMIO_SBDS | RETBLEED | GDS | ITS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xa6),
        max_stepping: 0x0,
        atom: false,
        bits: MMIO | RETBLEED | ITS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xa6),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | MMIO_SBDS | RETBLEED | GDS | ITS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x8c),
        max_stepping: 0xf,
        atom: false,
        bits: GDS | ITS | ITS_NATIVE_ONLY,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x8d),
        max_stepping: 0xf,
        atom: false,
        bits: GDS | ITS | ITS_NATIVE_ONLY,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x8a),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | MMIO_SBDS | RETBLEED,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xa7),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | RETBLEED | GDS | ITS | ITS_NATIVE_ONLY,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x97),
        max_stepping: 0xf,
        atom: true,
        bits: RFDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x97),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x9a),
        max_stepping: 0xf,
        atom: false,
        bits: RFDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xb7),
        max_stepping: 0xf,
        atom: true,
        bits: RFDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xb7),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xba),
        max_stepping: 0xf,
        atom: false,
        bits: RFDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xbf),
        max_stepping: 0xf,
        atom: false,
        bits: RFDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xaa),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xc5),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xc6),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xb5),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xbd),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x8f),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xad),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xcf),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xbe),
        max_stepping: 0xf,
        atom: false,
        bits: RFDS | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x96),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | MMIO_SBDS | RFDS,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x86),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | RFDS,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x9c),
        max_stepping: 0xf,
        atom: false,
        bits: MMIO | MMIO_SBDS | RFDS,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x5c),
        max_stepping: 0xf,
        atom: false,
        bits: RFDS,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x5f),
        max_stepping: 0xf,
        atom: false,
        bits: RFDS,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0x7a),
        max_stepping: 0xf,
        atom: false,
        bits: RFDS,
    },
    Vuln {
        vendor: Vendor::Intel,
        family: Some(6),
        model: Some(0xaf),
        max_stepping: 0xf,
        atom: false,
        bits: VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Amd,
        family: Some(0x15),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: RETBLEED,
    },
    Vuln {
        vendor: Vendor::Amd,
        family: Some(0x16),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: RETBLEED,
    },
    Vuln {
        vendor: Vendor::Amd,
        family: Some(0x17),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: RETBLEED | SMT_RSB | SRSO | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Hygon,
        family: Some(0x18),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: RETBLEED | SMT_RSB | SRSO | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Amd,
        family: Some(0x19),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: SRSO | TSA | VMSCAPE,
    },
    Vuln {
        vendor: Vendor::Amd,
        family: Some(0x1a),
        model: None,
        max_stepping: 0xf,
        atom: false,
        bits: SRSO | VMSCAPE,
    },
];

/// The CPU as Linux identifies it.
struct Cpu {
    vendor: Vendor,
    family: u32,
    model: u32,
    stepping: u32,
    atom: bool,
}

fn cpu() -> Cpu {
    use crate::arch::cpuid;
    let (max, b, c, d) = cpuid(0, 0);
    let id: Vec<u8> = [b, d, c].iter().flat_map(|r| r.to_le_bytes()).collect();
    let vendor = match &id[..] {
        b"GenuineIntel" => Vendor::Intel,
        b"AuthenticAMD" => Vendor::Amd,
        b"HygonGenuine" => Vendor::Hygon,
        b"CentaurHauls" => Vendor::Centaur,
        b"  Shanghai  " => Vendor::Zhaoxin,
        b"Geode by NSC" => Vendor::Nsc,
        b"Vortex86 SoC" => Vendor::Vortex,
        _ => Vendor::Other,
    };
    let sig = cpuid(1, 0).0;
    let base = (sig >> 8) & 0xf;
    let family = base + if base == 0xf { (sig >> 20) & 0xff } else { 0 };
    let model = ((sig >> 4) & 0xf)
        | if base >= 6 {
            ((sig >> 16) & 0xf) << 4
        } else {
            0
        };
    // The native core type (CPUID 0x1A), for hybrid parts.
    let atom = vendor == Vendor::Intel && max >= 0x1a && cpuid(0x1a, 0).0 >> 24 == 0x20;
    Cpu {
        vendor,
        family,
        model,
        stepping: sig & 0xf,
        atom,
    }
}

/// x86_match_cpu: the first entry that matches, its bits in `which`.
fn matches(table: &[Vuln], c: &Cpu, which: u32) -> bool {
    table
        .iter()
        .find(|v| {
            (v.vendor == Vendor::Any || v.vendor == c.vendor)
                && v.family.is_none_or(|f| f == c.family)
                && v.model.is_none_or(|m| m == c.model)
                && c.stepping <= v.max_stepping
                && (!v.atom || c.atom)
        })
        .is_some_and(|v| v.bits & which != 0)
}

/// Linux's bug bits (word 1 shifted up by 32), and whether it sets
/// X86_FEATURE_IBRS_ENHANCED.
fn compute() -> (u64, bool) {
    use crate::arch::cpuid;
    let c = cpu();
    let max = cpuid(0, 0).0;
    let ext = cpuid(0x8000_0000, 0).0;
    let leaf = |l: u32, s: u32| {
        let ok = if l >= 0x8000_0000 { l <= ext } else { l <= max };
        if ok { cpuid(l, s) } else { (0, 0, 0, 0) }
    };
    let bit = |r: u32, n: u32| r & (1 << n) != 0;
    let (_, _, ecx1, edx1) = leaf(1, 0);
    let (_, ebx7, _, edx7) = leaf(7, 0);
    let ebx88 = leaf(0x8000_0008, 0).1;
    let eax821 = leaf(0x8000_0021, 0).0;
    let hypervisor = bit(ecx1, 31);
    let xcr0 = crate::task::switch::xcr0();
    let avx = bit(ecx1, 28) && xcr0 & 6 == 6;
    let cap = if bit(edx7, 29) {
        crate::arch::msr::rdmsr_safe(0x10a).unwrap_or(0)
    } else {
        0
    };
    let wl = |w| matches(WHITELIST, &c, w);
    let bl = |w| matches(BLACKLIST, &c, w);
    let mut bugs = 0u64;
    let mut set = |n: u32| bugs |= 1 << n;
    let mut eibrs = false;
    // cpu_set_bug_bits. old_microcode is for bare metal only, where
    // Lynux doesn't check the microcode revision.
    'bits: {
        if !wl(NO_ITLB_MULTIHIT) && cap & PSCHANGE_MC_NO == 0 {
            set(23);
        }
        if wl(NO_SPECULATION) {
            break 'bits;
        }
        set(15);
        if !wl(NO_SPECTRE_V2) {
            set(16);
            set(37);
        }
        if !wl(NO_SSB) && cap & SSB_NO == 0 && !bit(ebx88, 26) {
            set(17);
        }
        // AutoIBRS stands for eIBRS unless SEV-SNP is on, which Lynux
        // never turns on.
        if cap & IBRS_ALL != 0 || bit(eax821, 8) {
            eibrs = true;
            if !wl(NO_EIBRS_PBRSB) && cap & PBRSB_NO == 0 {
                set(28);
            }
        }
        if !wl(NO_MDS) && cap & MDS_NO == 0 {
            set(19);
            if wl(MSBDS_ONLY) {
                set(20);
            }
        }
        if !wl(NO_SWAPGS) {
            set(21);
        }
        if cap & TAA_NO == 0 && (bit(ebx7, 11) || cap & TSX_CTRL_MSR != 0) {
            set(22);
        }
        if (bit(ecx1, 30) || bit(ebx7, 18)) && bl(SRBDS | MMIO_SBDS) {
            set(24);
        }
        let mmio_immune = cap & FBSDP_NO != 0 && cap & PSDP_NO != 0 && cap & SBDR_SSDP_NO != 0;
        if !mmio_immune && bl(MMIO) {
            set(25);
        }
        if !bit(ebx88, 29) && (bl(RETBLEED) || cap & RSBA != 0) {
            set(27);
        }
        if bl(SMT_RSB) {
            set(29);
        }
        if !bit(eax821, 29) && bl(SRSO) {
            set(32);
        }
        if bl(GDS) && cap & GDS_NO == 0 && avx {
            set(30);
        }
        let rfds = if cap & RFDS_NO != 0 {
            false
        } else {
            cap & RFDS_CLEAR != 0 || bl(RFDS)
        };
        if rfds {
            set(34);
        }
        if !wl(NO_BHI) && (eibrs || hypervisor) {
            set(35);
        }
        if bit(ebx88, 12) && !bit(ebx88, 30) {
            set(36);
        }
        // vulnerable_to_its; BHI_CTRL is CPUID 7.2 EDX bit 4.
        let bhi_ctrl = max >= 7 && leaf(7, 0).0 >= 2 && bit(leaf(7, 2).3, 4);
        let its =
            cap & ITS_NO == 0 && c.vendor == Vendor::Intel && !bhi_ctrl && (hypervisor || bl(ITS));
        if its {
            set(39);
            if bl(ITS_NATIVE_ONLY) {
                set(40);
            }
        }
        // TSA on AMD. (Linux's Zen-guest case can't apply here: it sets
        // X86_FEATURE_ZEN only later, in init_amd.)
        if c.vendor == Vendor::Amd {
            let ecx821 = leaf(0x8000_0021, 0).2;
            if (!bit(ecx821, 1) || !bit(ecx821, 2)) && bl(TSA) {
                set(41);
            }
        }
        if bl(VMSCAPE) && !hypervisor {
            set(42);
        }
        if wl(NO_MELTDOWN) || cap & RDCL_NO != 0 {
            break 'bits;
        }
        set(14);
        if wl(NO_L1TF) {
            break 'bits;
        }
        set(18);
    }
    // The vendors' init code.
    match c.vendor {
        Vendor::Amd | Vendor::Hygon => {
            if c.vendor == Vendor::Amd {
                match c.family {
                    0xf => {
                        set(11);
                        if c.model > 0x41 || (c.model == 0x41 && c.stepping >= 2) {
                            set(13);
                        }
                    }
                    0x10 => {
                        set(3);
                        if c.model > 2 || (c.model == 2 && c.stepping >= 1) {
                            set(13);
                        }
                    }
                    0x17 if matches!(c.model, 0x00..=0x2f | 0x50..=0x5f) => set(33),
                    _ => {}
                }
                // No XSaveErPtr.
                if c.family >= 6 && !bit(ebx88, 2) {
                    set(6);
                }
            }
            set(8);
            // check_null_seg_clears_base.
            if !bit(eax821, 6)
                && (hypervisor || !(matches!(c.family, 0x17 | 0x18) && null_seg_clears_base()))
            {
                set(10);
            }
        }
        Vendor::Intel => {
            if bit(edx1, 19) && c.family == 6 && matches!(c.model, 0x1d | 0x2e | 0x2f) {
                set(7);
            }
            if bit(ecx1, 3) && c.family == 6 && matches!(c.model, 0x5c | 0xbd) {
                set(12);
            }
        }
        _ => {}
    }
    CAP.store(cap, Ordering::Relaxed);
    let mut misc = 0;
    if bit(leaf(7, 0).3, 26) || bit(ebx88, 12) {
        misc |= HAS_IBPB;
    }
    if hypervisor {
        misc |= HYPERVISOR;
    }
    if bit(ecx1, 5) {
        misc |= HAS_VMX;
    }
    // IA32_MCU_OPT_CTRL's GDS_MITG_LOCKED, with the GDS control.
    if cap & GDS_CTRL != 0 && crate::arch::msr::rdmsr_safe(0x123).is_some_and(|v| v & (1 << 5) != 0)
    {
        misc |= GDS_LOCKED;
    }
    MISC.store(misc, Ordering::Relaxed);
    (bugs, eibrs)
}

/// detect_null_seg_behavior: whether loading a null fs selector clears
/// the fs base.
fn null_seg_clears_base() -> bool {
    use crate::arch::msr;
    let irq = crate::sync::irq_save();
    let old = msr::rdmsr(msr::FS_BASE);
    let fs: u16;
    // SAFETY: interrupts are off; fs and its base are put back.
    let tmp = unsafe {
        core::arch::asm!("mov {0:x}, fs", out(reg) fs, options(nostack));
        msr::wrmsr(msr::FS_BASE, 1);
        core::arch::asm!("mov fs, {0:e}", in(reg) 0u32, options(nostack));
        let tmp = msr::rdmsr(msr::FS_BASE);
        core::arch::asm!("mov fs, {0:e}", in(reg) fs as u32, options(nostack));
        msr::wrmsr(msr::FS_BASE, old);
        tmp
    };
    crate::sync::irq_restore(irq);
    tmp == 0
}

use core::sync::atomic::{AtomicU64, Ordering};

/// The result, set once at boot (bit 63, no bug's, holds IBRS_ENHANCED).
static BUGS: AtomicU64 = AtomicU64::new(0);

/// Decide the bugs on the boot CPU, after its setup (the IDT, for
/// rdmsr_safe; XCR0) and before any user task, as Linux does in
/// early_identify_cpu: the null-selector probe then sees only the
/// kernel's own fs.
pub fn init() {
    let (b, e) = compute();
    BUGS.store(b | (e as u64) << 63, Ordering::Release);
}

fn get() -> (u64, bool) {
    let v = BUGS.load(Ordering::Acquire);
    (v & !(1 << 63), v >> 63 != 0)
}

/// The bugs line's names, in Linux's bit order.
pub fn bugs() -> String {
    let b = get().0;
    let names: Vec<&str> = NAMES
        .iter()
        .enumerate()
        .filter(|&(i, n)| b & (1 << i) != 0 && !n.is_empty())
        .map(|(_, n)| *n)
        .collect();
    names.join(" ")
}

/// X86_FEATURE_IBRS_ENHANCED, which Linux sets on the way.
pub fn ibrs_enhanced() -> bool {
    get().1
}

/// /sys/devices/system/cpu/vulnerabilities: Linux 7.0's files, each as
/// cpu_show_common reports it with every mitigation off (Lynux applies
/// none), and neither page table isolation (meltdown) nor PTE inversion
/// (l1tf), which Lynux lacks; no text claims a protection Lynux doesn't
/// have (spectre_v1), and what Lynux can't tell is Unknown (old_microcode
/// on bare metal). Lynux has no SMT siblings (sched_smt_active).
pub fn vulnerabilities() -> Vec<(&'static str, String)> {
    let b = get().0;
    let misc = MISC.load(Ordering::Relaxed);
    let cap = CAP.load(Ordering::Relaxed);
    let has = |n: u32| b & (1 << n) != 0;
    let hyper = misc & HYPERVISOR != 0;
    let show = |n: u32, s: &str| {
        if has(n) {
            alloc::format!("{s}\n")
        } else {
            String::from("Not affected\n")
        }
    };
    let spectre_v2 = alloc::format!(
        "Vulnerable{}; STIBP: disabled; PBRSB-eIBRS: {}; BHI: {}",
        if misc & HAS_IBPB != 0 {
            "; IBPB: disabled"
        } else {
            ""
        },
        if has(28) {
            "Vulnerable"
        } else {
            "Not affected"
        },
        if has(35) {
            "Vulnerable"
        } else {
            "Not affected"
        },
    );
    let mds = if hyper {
        "Vulnerable; SMT Host state unknown"
    } else if has(20) {
        "Vulnerable; SMT vulnerable"
    } else {
        "Vulnerable; SMT disabled"
    };
    let itlb = if misc & HAS_VMX != 0 {
        "KVM: Mitigation: VMX disabled"
    } else {
        "KVM: Mitigation: VMX unsupported"
    };
    let gds = if hyper {
        "Unknown: Dependent on hypervisor status"
    } else if cap & GDS_CTRL == 0 {
        "Vulnerable: No microcode"
    } else if misc & GDS_LOCKED != 0 {
        "Mitigation: Microcode (locked)"
    } else {
        "Vulnerable"
    };
    alloc::vec![
        ("gather_data_sampling", show(30, gds)),
        // RISC-V's; Not affected elsewhere.
        ("ghostwrite", String::from("Not affected\n")),
        ("indirect_target_selection", show(39, "Vulnerable")),
        ("itlb_multihit", show(23, itlb)),
        ("l1tf", show(18, "Vulnerable")),
        ("mds", show(19, mds)),
        ("meltdown", show(14, "Vulnerable")),
        ("mmio_stale_data", show(25, "Vulnerable")),
        // A guest ignores the revision, as Linux does; on bare metal Lynux
        // has no table of current revisions to check it against.
        (
            "old_microcode",
            if hyper {
                String::from("Not affected\n")
            } else {
                String::from("Unknown: microcode revision not checked\n")
            },
        ),
        ("reg_file_data_sampling", show(34, "Vulnerable")),
        ("retbleed", show(27, "Vulnerable")),
        ("spec_rstack_overflow", show(32, "Vulnerable")),
        ("spec_store_bypass", show(17, "Vulnerable")),
        // Not Linux's no-mitigation text, which claims __user pointer
        // sanitization and usercopy barriers that Lynux lacks.
        ("spectre_v1", show(15, "Vulnerable")),
        ("spectre_v2", show(16, &spectre_v2)),
        ("srbds", show(24, "Vulnerable")),
        ("tsa", show(41, "Vulnerable")),
        ("tsx_async_abort", show(22, "Vulnerable")),
        ("vmscape", show(42, "Vulnerable")),
    ]
}
