//! CoreClean v1.0.0 — Immutable Windows System Protection Reference
//!
//! Compile-time protected path prefixes enforced before any dry-run or
//! cleanup operation. Paths matching these prefixes are unconditionally blocked.

pub const PROTECTED_SYSTEM_PREFIXES: &[&str] = &[
    r"\windows\system32",
    r"\windows\syswow64",
    r"\windows\winsxs",
    r"\windows\boot",
    r"\program files",
    r"\program files (x86)",
];

pub const PROTECTED_ROOT_FILES: &[&str] = &[
    "$mft",
    "$logfile",
    "$bitmap",
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
];
