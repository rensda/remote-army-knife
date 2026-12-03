//! The CPU of this build and of the PC it runs on. An x64 build on a Windows 11 ARM64 PC
//! (emulated) must update to the native ARM64 files, so the update choice asks the PC.

use rm_update::Arch;

/// The CPU this binary was built for.
pub fn build_arch() -> Arch {
    if cfg!(target_arch = "aarch64") {
        Arch::Arm64
    } else if cfg!(target_arch = "x86_64") {
        Arch::X64
    } else {
        Arch::Unknown
    }
}

/// `IMAGE_FILE_MACHINE_*` value to architecture; anything else is unknown.
pub fn arch_of_machine(machine: u16) -> Option<Arch> {
    match machine {
        0x8664 => Some(Arch::X64),
        0xAA64 => Some(Arch::Arm64),
        _ => None,
    }
}

/// The CPU of this PC. Windows asks the OS (`IsWow64Process2`), so an emulated x64 process
/// on ARM64 still sees ARM64; it falls back to [`build_arch`] when that fails or the value
/// is unknown. Other systems: [`build_arch`].
pub fn native_arch() -> Arch {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, IsWow64Process2};
        let (mut process, mut native) = (0u16, 0u16);
        // SAFETY: the pseudo handle of the current process and two valid out pointers.
        let ok = unsafe { IsWow64Process2(GetCurrentProcess(), &mut process, &mut native) };
        if ok != 0 {
            if let Some(a) = arch_of_machine(native) {
                return a;
            }
        }
    }
    build_arch()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn machine_codes_map_to_arch() {
        assert_eq!(arch_of_machine(0x8664), Some(Arch::X64));
        assert_eq!(arch_of_machine(0xAA64), Some(Arch::Arm64));
        assert_eq!(arch_of_machine(0x014C), None);
        assert_eq!(arch_of_machine(0), None);
    }

    #[test]
    fn native_arch_on_a_native_runner_is_the_build_arch() {
        // A native runner (the CI and dev machines for each build) reports its own CPU; an
        // x64 build emulated on ARM64 would report Arm64, which is the point of the function.
        assert_ne!(build_arch(), Arch::Unknown);
        assert_ne!(native_arch(), Arch::Unknown);
        #[cfg(not(windows))]
        assert_eq!(native_arch(), build_arch());
        #[cfg(all(windows, target_arch = "aarch64"))]
        assert_eq!(native_arch(), Arch::Arm64);
    }
}
