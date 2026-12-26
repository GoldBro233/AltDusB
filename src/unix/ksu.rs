use crate::config::MIN_KSU;
use anyhow::{Result, ensure};
use serde::Serialize;
#[cfg(target_os = "android")]
use std::ffi::CString;
use std::{
    fs,
    io::Read,
    mem,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::process::CommandExt,
    },
    path::Path,
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, atomic::AtomicBool, mpsc},
    time::{Duration, Instant},
};

const GET_INFO: libc::c_ulong = 0x80104b02;
const DISABLE_ESCAPE: libc::c_ulong = 0x4b15;
const KSU_PRCTL_MAGIC: u32 = 0xdead_beef;
const KSU_CMD_GET_VERSION: libc::c_ulong = 2;
const AID_SHELL: u32 = 2000;
const AID_NOBODY: u32 = 9999;

// Linux __NR_truncate (also KernelPatch's supercall syscall number on AArch64).
// Android libc omits SYS_truncate on aarch64, so define it from asm-generic/unistd.h.
#[cfg(target_arch = "aarch64")]
const NR_TRUNCATE: libc::c_long = 45;
#[cfg(target_arch = "x86_64")]
const NR_TRUNCATE: libc::c_long = libc::SYS_truncate;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum RootManager {
    #[serde(rename = "kernelsu")]
    KernelSu,
    #[serde(rename = "kernelsu_legacy")]
    KernelSuLegacy,
    #[serde(rename = "apatch")]
    APatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationMode {
    KsuNoNewPrivs,
    SeccompBpf,
}

#[derive(Clone, Debug, Serialize)]
pub struct Environment {
    pub manager: RootManager,
    pub isolation: IsolationMode,
    pub root_context: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kernelsu: Option<Info>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub apatch_version: Option<u32>,
}

#[repr(C)]
#[derive(Clone, Default, Debug, Serialize)]
pub struct Info {
    pub version: u32,
    pub flags: u32,
    pub features: u32,
    pub uapi_version: u32,
}

fn validate_info(info: &Info) -> Result<()> {
    ensure!(
        info.version >= MIN_KSU,
        "requires KernelSU v3.2.5 / {MIN_KSU}+; detected kernel {}",
        info.version
    );
    // UAPI is a minimum requirement, not an exact ksud/kernel version match.
    // The disposable-process DISABLE_ESCAPE_TO_ROOT probe below remains
    // mandatory, including on newer UAPI versions.
    ensure!(
        info.uapi_version >= 2,
        "unsupported KernelSU UAPI {}; requires >= 2 (kernel {})",
        info.uapi_version,
        info.version
    );
    Ok(())
}

fn driver() -> Result<OwnedFd> {
    let mut fd: i32 = -1;
    unsafe {
        libc::syscall(libc::SYS_reboot, 0xdeadbeefu32, 0xcafebabeu32, 0, &mut fd);
    }
    ensure!(fd >= 0, "KernelSU driver unavailable");
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    ensure!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
        "cannot protect KernelSU descriptor"
    );
    Ok(owned)
}

pub fn info() -> Result<Info> {
    let fd = driver()?;
    let mut info = Info::default();
    ensure!(
        unsafe { libc::ioctl(fd.as_raw_fd(), GET_INFO as _, &mut info) } == 0,
        "KernelSU UAPI query failed"
    );
    Ok(info)
}

fn legacy_ksu_version() -> Option<u32> {
    let mut version: u32 = 0;
    unsafe {
        libc::prctl(
            KSU_PRCTL_MAGIC as libc::c_int,
            KSU_CMD_GET_VERSION,
            &mut version as *mut u32,
            0,
            0,
        );
    }
    (version > 0).then_some(version)
}

fn apatch_present() -> bool {
    Path::new("/data/adb/ap/version").exists()
        || Path::new("/data/adb/apd").exists()
        || Path::new("/data/adb/ap/bin/busybox").exists()
}

fn apatch_version() -> Option<u32> {
    fs::read_to_string("/data/adb/ap/version")
        .ok()
        .and_then(|s| s.trim().parse::<u32>().ok())
}

fn ksu_files_present() -> bool {
    Path::new("/data/adb/ksud").exists() || Path::new("/data/adb/ksu/bin/busybox").exists()
}

fn current_context() -> Option<String> {
    let raw = fs::read_to_string("/proc/thread-self/attr/current").ok()?;
    let trimmed = raw.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

pub fn detect_manager() -> Option<RootManager> {
    if let Ok(ksu_info) = info() {
        return Some(if validate_info(&ksu_info).is_ok() {
            RootManager::KernelSu
        } else {
            RootManager::KernelSuLegacy
        });
    }
    if apatch_present() {
        return Some(RootManager::APatch);
    }
    if legacy_ksu_version().is_some() || ksu_files_present() {
        return Some(RootManager::KernelSuLegacy);
    }
    None
}

pub fn root_bin_dir(test: bool) -> &'static str {
    if test {
        return "/data/adb/ksu/bin";
    }
    match detect_manager() {
        Some(RootManager::APatch) => "/data/adb/ap/bin",
        _ => "/data/adb/ksu/bin",
    }
}

pub fn root_rc_file(test: bool) -> Option<&'static str> {
    if test {
        return Some("/data/adb/ksu/.ksurc");
    }
    match detect_manager() {
        Some(RootManager::APatch) => Some("/data/adb/ap/.aprc"),
        _ => Some("/data/adb/ksu/.ksurc"),
    }
}

pub fn prevent_escalation() -> Result<()> {
    let fd = driver()?;
    ensure!(
        unsafe {
            libc::ioctl(
                fd.as_raw_fd(),
                DISABLE_ESCAPE as _,
                std::ptr::null::<libc::c_void>(),
            )
        } == 0,
        "KSU_NO_NEW_PRIVS unavailable"
    );
    Ok(())
}

// Kernel-enforced seccomp-bpf filter for APatch and legacy KernelSU kernels
// lacking KSU_IOCTL_DISABLE_ESCAPE_TO_ROOT. Blocks binary execution and
// root-manager supercalls (KSU SYS_reboot / prctl(0xdeadbeef) and KernelPatch
// SYS_truncate) while keeping all networking and thread operations intact.
#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

pub fn install_seccomp_filter() -> Result<()> {
    const BPF_LD: u16 = 0x00;
    const BPF_W: u16 = 0x00;
    const BPF_ABS: u16 = 0x20;
    const BPF_JMP: u16 = 0x05;
    const BPF_JEQ: u16 = 0x10;
    const BPF_K: u16 = 0x00;
    const BPF_RET: u16 = 0x06;
    const PR_SET_SECCOMP: libc::c_int = 22;
    const SECCOMP_MODE_FILTER: libc::c_ulong = 2;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const DENY_EPERM: u32 = SECCOMP_RET_ERRNO | ((libc::EPERM as u32) & 0x0000_ffff);

    #[cfg(target_arch = "aarch64")]
    const AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64
    #[cfg(target_arch = "x86_64")]
    const AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64

    const fn stmt(code: u16, k: u32) -> SockFilter {
        SockFilter {
            code,
            jt: 0,
            jf: 0,
            k,
        }
    }
    const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
        SockFilter { code, jt, jf, k }
    }

    // Offsets into struct seccomp_data (little-endian):
    //   0: nr (u32), 4: arch (u32), 16: args[0] low u32.
    let filter: [SockFilter; 17] = [
        stmt(BPF_LD | BPF_W | BPF_ABS, 4),                 // 0: load arch
        jump(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH, 1, 0), // 1: require native arch
        stmt(BPF_RET | BPF_K, DENY_EPERM),                 // 2: reject foreign arch
        stmt(BPF_LD | BPF_W | BPF_ABS, 0),                 // 3: load syscall nr
        jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_execve as u32, 11, 0), // 4 -> 16
        jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_execveat as u32, 10, 0), // 5 -> 16
        jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_reboot as u32, 9, 0), // 6 -> 16
        jump(BPF_JMP | BPF_JEQ | BPF_K, NR_TRUNCATE as u32, 8, 0), // 7 -> 16
        jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_ptrace as u32, 7, 0), // 8 -> 16
        jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_mount as u32, 6, 0), // 9 -> 16
        jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::SYS_init_module as u32,
            5,
            0,
        ), // 10 -> 16
        jump(
            BPF_JMP | BPF_JEQ | BPF_K,
            libc::SYS_finit_module as u32,
            4,
            0,
        ), // 11 -> 16
        jump(BPF_JMP | BPF_JEQ | BPF_K, libc::SYS_prctl as u32, 0, 2), // 12: non-prctl -> 15
        stmt(BPF_LD | BPF_W | BPF_ABS, 16),                // 13: load prctl option
        jump(BPF_JMP | BPF_JEQ | BPF_K, KSU_PRCTL_MAGIC, 1, 0), // 14: legacy KSU -> 16
        stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),          // 15: allow
        stmt(BPF_RET | BPF_K, DENY_EPERM),                 // 16: deny with EPERM
    ];

    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0,
        "no_new_privs failed"
    );
    ensure!(
        unsafe { libc::prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog, 0, 0) } == 0,
        "seccomp-bpf installation failed: {}",
        std::io::Error::last_os_error()
    );
    Ok(())
}

/// Invoked in a disposable child process to verify the running kernel actively
/// enforces seccomp-bpf blocking of execve/execveat and root supercalls.
pub fn probe_seccomp() -> Result<()> {
    install_seccomp_filter()?;
    let assert_eperm = |rc: libc::c_long, label: &str| -> Result<()> {
        let err = std::io::Error::last_os_error().raw_os_error();
        ensure!(
            rc == -1 && err == Some(libc::EPERM),
            "seccomp-bpf did not block {label} (rc={rc}, errno={err:?})"
        );
        Ok(())
    };
    assert_eperm(
        unsafe {
            libc::syscall(
                libc::SYS_execve,
                std::ptr::null::<libc::c_char>(),
                std::ptr::null::<*const libc::c_char>(),
                std::ptr::null::<*const libc::c_char>(),
            )
        },
        "execve",
    )?;
    assert_eperm(
        unsafe {
            libc::syscall(
                libc::SYS_execveat,
                -1i32,
                std::ptr::null::<libc::c_char>(),
                std::ptr::null::<*const libc::c_char>(),
                std::ptr::null::<*const libc::c_char>(),
                0i32,
            )
        },
        "execveat",
    )?;
    assert_eperm(
        unsafe { libc::syscall(NR_TRUNCATE, std::ptr::null::<libc::c_char>(), 0i64) },
        "truncate",
    )?;
    assert_eperm(
        unsafe {
            libc::syscall(
                libc::SYS_reboot,
                KSU_PRCTL_MAGIC,
                0xcafebabeu32,
                0,
                std::ptr::null_mut::<libc::c_int>(),
            )
        },
        "reboot",
    )?;
    assert_eperm(
        unsafe { libc::prctl(KSU_PRCTL_MAGIC as libc::c_int, KSU_CMD_GET_VERSION, 0, 0, 0) as _ },
        "prctl(0xdeadbeef)",
    )?;
    // Verify benign prctl used by thread naming still succeeds.
    let mut name = [0u8; 16];
    ensure!(
        unsafe { libc::prctl(libc::PR_GET_NAME, name.as_mut_ptr(), 0, 0, 0) } == 0,
        "seccomp-bpf unexpectedly blocked benign prctl"
    );
    Ok(())
}

pub fn check() -> Result<Environment> {
    ensure!(unsafe { libc::geteuid() } == 0, "requires root");
    ensure!(
        property("ro.build.version.sdk")?.parse::<u32>()? >= 30,
        "requires Android 11+"
    );
    ensure!(cfg!(target_arch = "aarch64"), "requires ARM64");

    let exe = std::env::current_exe()?;
    if let Ok(ksu_info) = info() {
        if validate_info(&ksu_info).is_ok() {
            // Probe in a disposable process: this flag must never taint the supervisor.
            let status = Command::new(&exe).arg("probe-ksu").status()?;
            if status.success() {
                return Ok(Environment {
                    manager: RootManager::KernelSu,
                    isolation: IsolationMode::KsuNoNewPrivs,
                    root_context: current_context().unwrap_or_else(|| "u:r:ksu:s0".into()),
                    kernelsu: Some(ksu_info),
                    apatch_version: None,
                });
            }
        }
        let status = Command::new(&exe).arg("probe-seccomp").status()?;
        ensure!(
            status.success(),
            "kernel does not support KSU_NO_NEW_PRIVS or seccomp-bpf isolation"
        );
        return Ok(Environment {
            manager: RootManager::KernelSuLegacy,
            isolation: IsolationMode::SeccompBpf,
            root_context: current_context().unwrap_or_else(|| "u:r:ksu:s0".into()),
            kernelsu: Some(ksu_info),
            apatch_version: None,
        });
    }

    if apatch_present() {
        let status = Command::new(&exe).arg("probe-seccomp").status()?;
        ensure!(
            status.success(),
            "kernel does not enforce seccomp-bpf worker isolation"
        );
        return Ok(Environment {
            manager: RootManager::APatch,
            isolation: IsolationMode::SeccompBpf,
            root_context: current_context().unwrap_or_else(|| "u:r:magisk:s0".into()),
            kernelsu: None,
            apatch_version: apatch_version(),
        });
    }

    if let Some(version) = legacy_ksu_version() {
        let status = Command::new(&exe).arg("probe-seccomp").status()?;
        ensure!(
            status.success(),
            "kernel does not enforce seccomp-bpf worker isolation"
        );
        return Ok(Environment {
            manager: RootManager::KernelSuLegacy,
            isolation: IsolationMode::SeccompBpf,
            root_context: current_context().unwrap_or_else(|| "u:r:ksu:s0".into()),
            kernelsu: Some(Info {
                version,
                ..Info::default()
            }),
            apatch_version: None,
        });
    }

    if ksu_files_present() {
        let status = Command::new(&exe).arg("probe-seccomp").status()?;
        ensure!(
            status.success(),
            "kernel does not enforce seccomp-bpf worker isolation"
        );
        return Ok(Environment {
            manager: RootManager::KernelSuLegacy,
            isolation: IsolationMode::SeccompBpf,
            root_context: current_context().unwrap_or_else(|| "u:r:ksu:s0".into()),
            kernelsu: None,
            apatch_version: None,
        });
    }

    anyhow::bail!("supported root manager unavailable (requires KernelSU or APatch)")
}

pub fn context(name: &str) -> Result<()> {
    fs::write("/proc/thread-self/attr/current", name)?;
    Ok(())
}

fn find_su() -> &'static str {
    for candidate in ["/system/bin/su", "/data/adb/ap/bin/su", "/system/xbin/su"] {
        if Path::new(candidate).exists() {
            return candidate;
        }
    }
    "/system/bin/su"
}

fn try_ksu_no_new_privs() -> bool {
    info().ok().filter(|i| validate_info(i).is_ok()).is_some() && prevent_escalation().is_ok()
}

/// Invoked only in a disposable local diagnostic process. It execs su after
/// dropping to the normal shell service identity. Only the blocked diagnostic
/// applies escalation isolation; normal shell services follow root manager authorization.
pub fn probe_shell_su(allow: bool) -> Result<()> {
    use std::os::unix::process::CommandExt;
    ensure!(unsafe { libc::geteuid() } == 0, "probe requires root");
    let use_seccomp = if !allow {
        !try_ksu_no_new_privs()
    } else {
        false
    };
    restrict_service(false, false)?;
    if use_seccomp {
        install_seccomp_filter()?;
    }
    let error = Command::new(find_su())
        .args(["-c", "id -u"])
        .env_clear()
        .env("PATH", "/system/bin:/system/xbin:/data/adb/ap/bin")
        .exec();
    Err(error.into())
}

pub fn verify_su_isolation() -> Result<()> {
    use std::os::unix::process::CommandExt;
    let mut outcomes = vec![];
    for mode in ["allow", "block"] {
        let mut command = Command::new(std::env::current_exe()?);
        command
            .args(["probe-shell-su", mode])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) < 0
                    || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.spawn()?;
        let mut output = child.stdout.take().unwrap();
        let reader = std::thread::spawn(move || {
            let mut data = vec![];
            output
                .by_ref()
                .take(1024)
                .read_to_end(&mut data)
                .map(|_| data)
        });
        let deadline = Instant::now() + Duration::from_secs(5);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break status;
            }
            if Instant::now() >= deadline {
                unsafe {
                    libc::kill(-(child.id() as i32), libc::SIGKILL);
                }
                let _ = child.wait();
                anyhow::bail!(
                    "su probe timed out; pre-authorize shell in your root manager before testing"
                )
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        let bytes = reader
            .join()
            .map_err(|_| anyhow::anyhow!("probe reader failed"))??;
        outcomes.push(status.success() && bytes == b"0\n");
    }
    ensure!(
        outcomes[0],
        "baseline su did not obtain root; authorize shell in your root manager and repeat"
    );
    ensure!(!outcomes[1], "worker isolation failed to block su");
    Ok(())
}

pub fn restrict_network(test: bool) -> Result<()> {
    restrict_worker(test, "u:r:altdusb_net:s0", &[3003], AID_NOBODY)
}

pub(super) fn restrict_abstract_forward(test: bool) -> Result<()> {
    // Keep AID_SHELL so localabstract: peers checking SO_PEERCRED uid == 2000
    // (such as WebView/Chrome DevTools) continue to work; seccomp-bpf blocks execve/su.
    restrict_worker(test, "u:r:altdusb_forward:s0", &[], AID_SHELL)
}

fn restrict_worker(test: bool, domain: &str, groups: &[u32], fallback_uid: u32) -> Result<()> {
    if test {
        ensure!(
            !cfg!(target_os = "android"),
            "test mode is unavailable on Android"
        );
        return Ok(());
    }
    let has_ksu_nnp = try_ksu_no_new_privs();
    let uid = if has_ksu_nnp { AID_SHELL } else { fallback_uid };
    identity(uid, groups)?;
    context(domain)?;
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } == 0,
        "no_new_privs failed"
    );
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } == 0,
        "dump protection failed"
    );
    if !has_ksu_nnp {
        install_seccomp_filter()?;
    }
    Ok(())
}

pub fn restrict_service(root: bool, test: bool) -> Result<()> {
    if test {
        ensure!(
            !cfg!(target_os = "android"),
            "test mode is unavailable on Android"
        );
        return Ok(());
    }
    if root {
        let target = match detect_manager() {
            Some(RootManager::APatch) => {
                current_context().unwrap_or_else(|| "u:r:magisk:s0".into())
            }
            _ => current_context().unwrap_or_else(|| "u:r:ksu:s0".into()),
        };
        context(&target)?;
        return Ok(());
    }
    // AOSP adbd supplemental groups, API 30 baseline.
    identity(
        AID_SHELL,
        &[
            1004, 1007, 1011, 1015, 1028, 1078, 3001, 3002, 3003, 3006, 3009, 3011,
        ],
    )?;
    context("u:r:shell:s0")?;
    Ok(())
}

fn identity(uid: u32, groups: &[u32]) -> Result<()> {
    // Drop the capability bounding set before giving up CAP_SETPCAP.
    for cap in 0..64 {
        let present = unsafe { libc::prctl(libc::PR_CAPBSET_READ, cap, 0, 0, 0) };
        if present < 0 {
            ensure!(
                std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL),
                "capability query failed"
            );
            break;
        }
        ensure!(
            unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) } == 0,
            "capability bounding drop failed"
        );
    }
    ensure!(
        unsafe { libc::setgroups(groups.len(), groups.as_ptr()) } == 0,
        "setgroups failed"
    );
    ensure!(
        unsafe { libc::setresgid(uid, uid, uid) } == 0
            && unsafe { libc::setresuid(uid, uid, uid) } == 0,
        "identity drop failed"
    );
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    #[derive(Clone, Copy)]
    struct Caps {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let header = Header {
        version: 0x20080522,
        pid: 0,
    };
    let data = [Caps {
        effective: 0,
        permitted: 0,
        inheritable: 0,
    }; 2];
    ensure!(
        unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } == 0,
        "capability drop failed"
    );
    ensure!(
        unsafe { libc::getuid() } == uid && unsafe { libc::geteuid() } == uid,
        "identity verification failed"
    );
    Ok(())
}

#[cfg(target_os = "android")]
unsafe extern "C" {
    fn __system_property_get(name: *const libc::c_char, value: *mut libc::c_char) -> libc::c_int;
    fn __system_property_area_serial() -> u32;
    fn __system_property_wait(
        info: *const libc::c_void,
        old: u32,
        new: *mut u32,
        timeout: *const libc::timespec,
    ) -> bool;
}

pub fn watch_properties() -> Arc<AtomicBool> {
    let changed = Arc::new(AtomicBool::new(false));
    #[cfg(target_os = "android")]
    {
        let flag = changed.clone();
        std::thread::spawn(move || {
            let mut serial = unsafe { __system_property_area_serial() };
            loop {
                let timeout = libc::timespec {
                    tv_sec: 1,
                    tv_nsec: 0,
                };
                let mut next = serial;
                if unsafe { __system_property_wait(std::ptr::null(), serial, &mut next, &timeout) }
                {
                    serial = next;
                    flag.store(true, std::sync::atomic::Ordering::Release);
                }
            }
        });
    }
    changed
}

pub fn property(name: &str) -> Result<String> {
    #[cfg(target_os = "android")]
    {
        let name = CString::new(name)?;
        let mut buf = [0 as libc::c_char; 92];
        let n = unsafe { __system_property_get(name.as_ptr(), buf.as_mut_ptr()) };
        ensure!(n >= 0, "property read failed");
        Ok(unsafe { std::ffi::CStr::from_ptr(buf.as_ptr()) }
            .to_str()?
            .to_owned())
    }
    #[cfg(not(target_os = "android"))]
    {
        let _ = name;
        anyhow::bail!("Android properties unavailable")
    }
}

pub fn native_properties() -> Result<Option<String>> {
    native_property_status(
        &property("init.svc.adbd")?,
        &property("persist.adb.tls_server.enable")?,
        &property("sys.usb.state")?,
    )
}

fn native_property_status(adbd: &str, wireless: &str, usb: &str) -> Result<Option<String>> {
    if wireless == "1" {
        return Ok(Some("Native wireless debugging is enabled".into()));
    }
    if usb.split(',').any(|s| s == "adb") {
        return Ok(Some("Native USB debugging is enabled".into()));
    }
    match adbd {
        "running" | "restarting" | "stopping" => {
            Ok(Some("Native adbd is running or stopping".into()))
        }
        // init may not publish a state until this disabled service first runs.
        // The caller ALSO requires a successful settings + /proc check; an
        // empty property alone is never sufficient to resume the daemon.
        "stopped" | "" => Ok(None),
        _ => anyhow::bail!("Cannot determine native adbd state"),
    }
}

pub const SETTINGS_UNAVAILABLE: &str =
    "Debugging settings are temporarily unavailable; keeping connections";
const SETTINGS_GRACE: Duration = Duration::from_secs(120);

#[derive(Debug, PartialEq, Eq)]
enum NativeState {
    Clear,
    Paused(String),
    Grace,
}

fn native_state(
    last_clear: &mut Option<Instant>,
    processes: Result<Option<String>>,
    settings: Result<Option<String>>,
    now: Instant,
) -> NativeState {
    let settings_failed = matches!(processes, Ok(None)) && settings.is_err();
    match processes.and_then(|reason| {
        if reason.is_some() {
            Ok(reason)
        } else {
            settings
        }
    }) {
        Ok(None) => {
            *last_clear = Some(now);
            NativeState::Clear
        }
        Ok(Some(reason)) => {
            *last_clear = None;
            NativeState::Paused(reason)
        }
        Err(_)
            if settings_failed
                && last_clear
                    .is_some_and(|checked| now.duration_since(checked) < SETTINGS_GRACE) =>
        {
            // Only settings failures may reuse a recent successful check.
            // Do not refresh its timestamp until settings can be read again.
            NativeState::Grace
        }
        Err(error) => {
            *last_clear = None;
            NativeState::Paused(format!(
                "Cannot read native debugging settings or processes; service paused: {error}"
            ))
        }
    }
}

struct NativeSnapshot {
    checked_at: Instant,
    state: NativeState,
}

pub struct NativeMonitor {
    snapshot: Arc<Mutex<Option<NativeSnapshot>>>,
    _lifetime: mpsc::Sender<()>,
}

impl NativeMonitor {
    pub fn start() -> Result<Self> {
        let mut last_clear = None;
        Self::spawn(move || {
            let processes = native_processes();
            let settings = if matches!(processes, Ok(None)) {
                read_native_settings()
            } else {
                // Do not wait on Android Binder when /proc already requires a pause.
                Ok(None)
            };
            native_state(&mut last_clear, processes, settings, Instant::now())
        })
    }

    fn spawn(mut check: impl FnMut() -> NativeState + Send + 'static) -> Result<Self> {
        let snapshot = Arc::new(Mutex::new(None));
        let state = snapshot.clone();
        let (lifetime, receiver) = mpsc::channel();
        std::thread::Builder::new()
            .name("native-debug-check".into())
            .spawn(move || {
                loop {
                    let result = check();
                    *state.lock().unwrap() = Some(NativeSnapshot {
                        checked_at: Instant::now(),
                        state: result,
                    });
                    // Disconnect on drop stops the monitor without blocking the daemon.
                    if matches!(
                        receiver.recv_timeout(Duration::from_secs(3)),
                        Err(mpsc::RecvTimeoutError::Disconnected)
                    ) {
                        break;
                    }
                }
            })?;
        Ok(Self {
            snapshot,
            _lifetime: lifetime,
        })
    }

    pub(super) fn wait_first_check(&self) -> Result<()> {
        let start = Instant::now();
        while self.snapshot.lock().unwrap().is_none() {
            ensure!(
                start.elapsed() < Duration::from_secs(3),
                "native debugging check timed out"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        Ok(())
    }

    pub fn status(&self, running: bool) -> (Option<String>, bool) {
        match &*self.snapshot.lock().unwrap() {
            None => (
                Some("Checking native debugging settings and processes".into()),
                false,
            ),
            Some(snapshot) if snapshot.checked_at.elapsed() > Duration::from_secs(6) => (
                Some("Native debugging check is stale; service paused".into()),
                false,
            ),
            Some(snapshot) => match &snapshot.state {
                NativeState::Clear => (None, false),
                NativeState::Paused(reason) => (Some(reason.clone()), false),
                NativeState::Grace if running => (None, true),
                NativeState::Grace => (
                    Some("Checking native debugging settings and processes".into()),
                    false,
                ),
            },
        }
    }
}

pub(super) fn native_processes() -> Result<Option<String>> {
    Ok(process_running("adbd")?.then(|| "A running native adbd process was detected".into()))
}

pub(super) fn process_running(process: &str) -> Result<bool> {
    // Detect an adbd launched outside init as well. Vanishing /proc entries are
    // normal; unreadable process state is conservatively treated as unknown.
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        match fs::read_to_string(entry.path().join("comm")) {
            Ok(name) if name.trim() == process => {
                return Ok(true);
            }
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) if e.raw_os_error() == Some(libc::ESRCH) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}

fn read_native_settings() -> Result<Option<String>> {
    let child = Command::new("/system/bin/settings")
        .args(["list", "global"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0)
        .spawn()?;
    let output = settings_output(child, Duration::from_secs(2))?;
    native_settings_status(std::str::from_utf8(&output)?)
}

fn settings_output(mut child: Child, timeout: Duration) -> Result<Vec<u8>> {
    let mut stdout = child.stdout.take().unwrap();
    let result = (|| -> Result<Vec<u8>> {
        super::nonblocking(&stdout)?;
        let mut out = vec![];
        let mut eof = false;
        let deadline = Instant::now() + timeout;
        let mut buffer = [0; 8192];
        loop {
            ensure!(
                Instant::now() < deadline,
                "Timed out reading debugging settings"
            );
            if !eof {
                match stdout.read(&mut buffer) {
                    Ok(0) => eof = true,
                    Ok(n) => {
                        ensure!(
                            out.len() + n <= 1024 * 1024,
                            "Cannot read system debugging settings"
                        );
                        out.extend_from_slice(&buffer[..n]);
                        continue;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            if let Some(status) = child.try_wait()? {
                ensure!(status.success(), "Cannot read system debugging settings");
                if eof {
                    return Ok(out);
                }
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    })();
    if result.is_err() {
        // settings can wrap cmd; kill the private group as well as the wrapper.
        // A descendant holding stdout must not strand the monitor during reboot.
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let _ = child.wait();
    }
    result
}

fn native_settings_status(text: &str) -> Result<Option<String>> {
    ensure!(
        text.contains('='),
        "System debugging settings are unavailable"
    );
    for line in text.lines() {
        if let Some(("adb_enabled" | "adb_wifi_enabled", value)) = line.split_once('=') {
            match value {
                "1" => {
                    return Ok(Some(
                        "Native debugging is enabled in developer options".into(),
                    ));
                }
                "0" => {}
                _ => anyhow::bail!("Unrecognized native debugging setting"),
            }
        }
    }
    // Unset adb settings have Android's disabled default, provided the global
    // settings read itself succeeded. Empty/failed output is never accepted.
    Ok(None)
}

pub fn child_setup() -> Result<()> {
    ensure!(
        unsafe { libc::fcntl(3, libc::F_SETFD, libc::FD_CLOEXEC) } == 0,
        "missing bootstrap descriptor"
    );
    ensure!(
        unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) } == 0,
        "parent death signal failed"
    );
    ensure!(unsafe { libc::getppid() } > 1, "supervisor exited");
    let zero: libc::rlimit = unsafe { mem::zeroed() };
    unsafe {
        libc::setrlimit(libc::RLIMIT_CORE, &zero);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "linux")]
    #[test]
    fn settings_reader_bounds_hung_binder_calls_and_inherited_stdout() {
        let command = |script| {
            Command::new("/bin/sh")
                .args(["-c", script])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .process_group(0)
                .spawn()
                .unwrap()
        };
        assert_eq!(
            settings_output(command("printf 'adb_enabled=0\\n'"), Duration::from_secs(2)).unwrap(),
            b"adb_enabled=0\n"
        );
        for script in ["sleep 30", "sleep 30 & exit 0"] {
            let started = Instant::now();
            assert!(settings_output(command(script), Duration::from_millis(100)).is_err());
            assert!(started.elapsed() < Duration::from_secs(2));
        }
    }

    fn unavailable() -> Result<Option<String>> {
        anyhow::bail!("settings provider unavailable")
    }

    #[test]
    fn settings_grace_requires_a_recent_success_and_does_not_extend_it() {
        let mut last_clear = None;
        let now = Instant::now();
        assert!(matches!(
            native_state(&mut last_clear, Ok(None), unavailable(), now),
            NativeState::Paused(_)
        ));
        assert_eq!(
            native_state(&mut last_clear, Ok(None), Ok(None), now),
            NativeState::Clear
        );
        assert_eq!(
            native_state(
                &mut last_clear,
                Ok(None),
                unavailable(),
                now + Duration::from_secs(90)
            ),
            NativeState::Grace
        );
        assert_eq!(last_clear, Some(now));
        assert!(matches!(
            native_state(
                &mut last_clear,
                Ok(None),
                unavailable(),
                now + SETTINGS_GRACE
            ),
            NativeState::Paused(_)
        ));
        assert!(last_clear.is_none());
        assert!(matches!(
            native_state(
                &mut last_clear,
                Ok(None),
                unavailable(),
                now + SETTINGS_GRACE
            ),
            NativeState::Paused(_)
        ));
        let recovered = now + SETTINGS_GRACE;
        assert_eq!(
            native_state(&mut last_clear, Ok(None), Ok(None), recovered),
            NativeState::Clear
        );
        assert_eq!(last_clear, Some(recovered));
    }

    #[test]
    fn native_debugging_and_proc_errors_bypass_settings_grace() {
        let now = Instant::now();
        for (processes, settings) in [
            (Ok(Some("adbd running".into())), unavailable()),
            (Err(anyhow::anyhow!("proc unavailable")), unavailable()),
            (Ok(None), Ok(Some("debugging enabled".into()))),
        ] {
            let mut last_clear = Some(now);
            assert!(matches!(
                native_state(&mut last_clear, processes, settings, now),
                NativeState::Paused(_)
            ));
            assert!(last_clear.is_none());
        }
    }

    #[test]
    fn settings_grace_allows_preservation_but_not_startup_or_stale_checks() {
        let (lifetime, _receiver) = mpsc::channel();
        let monitor = NativeMonitor {
            snapshot: Arc::new(Mutex::new(Some(NativeSnapshot {
                checked_at: Instant::now(),
                state: NativeState::Grace,
            }))),
            _lifetime: lifetime,
        };
        assert_eq!(monitor.status(true), (None, true));
        assert!(monitor.status(false).0.is_some());
        monitor
            .snapshot
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .checked_at -= Duration::from_secs(7);
        assert!(monitor.status(true).0.is_some());
        assert!(!monitor.status(true).1);
    }

    #[test]
    fn native_properties_handle_never_started_and_active_adbd() {
        assert!(native_property_status("", "", "").unwrap().is_none());
        assert!(
            native_property_status("stopped", "0", "mtp")
                .unwrap()
                .is_none()
        );
        for state in ["running", "restarting", "stopping"] {
            assert!(native_property_status(state, "0", "mtp").unwrap().is_some());
        }
        assert!(native_property_status("", "1", "").unwrap().is_some());
        assert!(
            native_property_status("", "0", "mtp,adb")
                .unwrap()
                .is_some()
        );
        assert!(native_property_status("invalid-state", "0", "mtp").is_err());
    }

    #[test]
    fn native_settings_distinguish_unset_from_unreadable() {
        assert!(native_settings_status("boot_count=1\n").unwrap().is_none());
        assert!(
            native_settings_status("adb_enabled=0\nadb_wifi_enabled=0\n")
                .unwrap()
                .is_none()
        );
        assert!(native_settings_status("adb_enabled=1\n").unwrap().is_some());
        assert!(
            native_settings_status("adb_wifi_enabled=1\n")
                .unwrap()
                .is_some()
        );
        assert!(native_settings_status("").is_err());
        assert!(native_settings_status("Permission denied").is_err());
        assert!(native_settings_status("adb_enabled=unknown\n").is_err());
    }

    #[test]
    fn native_monitor_stays_responsive_and_pauses_until_checked_or_when_stale() {
        let (release, blocked) = mpsc::channel();
        let (entered, checking) = mpsc::channel();
        let monitor = NativeMonitor::spawn(move || {
            entered.send(()).unwrap();
            blocked.recv().unwrap()
        })
        .unwrap();
        checking.recv_timeout(Duration::from_secs(2)).unwrap();
        // The check is still blocked: querying the supervisor's cached state
        // must return immediately and must not allow startup yet.
        assert!(monitor.status(false).0.is_some());
        release.send(NativeState::Clear).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while monitor.snapshot.lock().unwrap().is_none() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(monitor.status(false).0.is_none());
        monitor
            .snapshot
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .checked_at = Instant::now() - Duration::from_secs(7);
        assert!(monitor.status(true).0.unwrap().contains("stale"));
    }

    #[test]
    fn native_monitor_keeps_failed_checks_paused() {
        let monitor =
            NativeMonitor::spawn(|| NativeState::Paused("simulated read failure".into())).unwrap();
        let deadline = Instant::now() + Duration::from_secs(2);
        while monitor.snapshot.lock().unwrap().is_none() {
            assert!(Instant::now() < deadline);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(
            monitor
                .status(true)
                .0
                .unwrap()
                .contains("simulated read failure")
        );
    }

    #[test]
    fn accepts_minimum_and_newer_uapis_with_metadata_flags() {
        for uapi_version in [2, 3, 4, 5, u32::MAX] {
            // Includes UAPI 4's BUNDLED bit and future metadata bits. Flags
            // and max feature ID do not determine privilege restrictions.
            let info = Info {
                version: MIN_KSU,
                flags: u32::MAX,
                features: u32::MAX,
                uapi_version,
            };
            validate_info(&info).unwrap();
        }
    }

    #[test]
    fn rejects_old_kernels_and_reports_too_old_uapis() {
        for uapi_version in [2, 3, 4, 5, u32::MAX] {
            let info = Info {
                version: MIN_KSU - 1,
                uapi_version,
                ..Info::default()
            };
            assert!(validate_info(&info).is_err());
        }
        for uapi_version in [0, 1] {
            let info = Info {
                version: MIN_KSU + 100,
                uapi_version,
                ..Info::default()
            };
            let error = validate_info(&info).unwrap_err().to_string();
            assert!(error.contains(&format!("UAPI {uapi_version};")));
            assert!(error.contains("requires >= 2"));
        }
    }

    #[cfg(any(target_arch = "aarch64", target_arch = "x86_64"))]
    #[test]
    fn seccomp_filter_blocks_exec_and_supercalls_in_child() {
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork failed");
        if pid == 0 {
            let code = if probe_seccomp().is_ok() { 0 } else { 1 };
            unsafe { libc::_exit(code) };
        }
        let mut status: libc::c_int = 0;
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "seccomp probe child failed with status {status}"
        );
    }
}
