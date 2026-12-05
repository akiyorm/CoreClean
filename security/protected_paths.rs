//! CoreClean v1.0.0 — Immutable Windows System Protection Reference
//!
//! Compile-time protected path prefixes and critical volume files enforced
//! before any dry-run simulation or cleanup execution. Paths matching these
//! rules are unconditionally blocked at the backend engine level.

pub const PROTECTED_SYSTEM_PREFIXES: &[&str] = &[
    r"\windows\system32",
    r"\windows\syswow64",
    r"\windows\winsxs",
    r"\windows\boot",
    r"\windows\servicing",
    r"\program files",
    r"\program files (x86)",
    r"\programdata\microsoft\windows",
    r"\recovery",
];

pub const PROTECTED_ROOT_FILES: &[&str] = &[
    "$mft",
    "$mftmirr",
    "$logfile",
    "$volume",
    "$bitmap",
    "pagefile.sys",
    "hiberfil.sys",
    "swapfile.sys",
    "bootmgr",
    "ntuser.dat",
];
