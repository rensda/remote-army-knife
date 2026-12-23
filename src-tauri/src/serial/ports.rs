//! The serial ports of this PC, for the port picker, and what stands behind a name that is not
//! among them.

use std::path::{Component, Path, PathBuf};

use serialport::SerialPortType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInfo {
    pub name: String,
    /// USB manufacturer and product, when the port is a USB adapter.
    pub label: Option<String>,
}

/// Device names the Linux picker offers: USB serial adapters (`ttyUSB`), USB CDC-ACM devices
/// such as console cables of switches (`ttyACM`) and built-in UARTs (`ttyS`). Other devices
/// (Bluetooth `rfcomm`, board UARTs) can still be typed in as "Other port".
pub fn shown_on_linux(name: &str) -> bool {
    ["/dev/ttyUSB", "/dev/ttyACM", "/dev/ttyS"]
        .iter()
        .any(|p| name.strip_prefix(p).is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit())))
}

/// All ports, sorted by name. On macOS only `/dev/cu.*` (the `tty.*` twins wait for carrier);
/// on Linux only [`shown_on_linux`]. Linux lists them from udev, which skips built-in `ttyS`
/// ports without hardware behind them (and those this user may not open).
pub fn list_ports() -> Vec<PortInfo> {
    let mut v: Vec<PortInfo> = serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        .filter(|p| !(cfg!(target_os = "macos") && p.port_name.starts_with("/dev/tty.")))
        .filter(|p| !cfg!(target_os = "linux") || shown_on_linux(&p.port_name))
        .map(|p| {
            let label = match p.port_type {
                SerialPortType::UsbPort(u) => {
                    let s = [u.manufacturer, u.product]
                        .into_iter()
                        .flatten()
                        .filter(|s| !s.trim().is_empty())
                        .collect::<Vec<_>>()
                        .join(" ");
                    (!s.is_empty()).then_some(s)
                }
                _ => None,
            };
            PortInfo { name: p.port_name, label }
        })
        .collect();
    v.sort_by(|a, b| a.name.cmp(&b.name));
    v
}

/// Longest port name RAK takes on macOS and Linux: its own question shows it in full.
/// `/dev/serial/by-id/` with the longest file name fits.
pub const PORT_NAME_MAX: usize = 300;

/// What stands behind a port name on macOS and Linux, where it can be the path of anything.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortState {
    /// The system lists it as a serial port.
    Listed,
    /// No serial port for sure: a file, a folder, a pipe or a disk, something outside `/dev`, or
    /// a path RAK does not even look up.
    NoDevice,
    /// The list does not have it: a link with a name of its own (`/dev/serial/by-id/..`), a kind
    /// of port the picker leaves out, an unplugged adapter, or another device of the system.
    Unlisted {
        /// The device behind the name; `None`: nothing there now.
        device: Option<String>,
        /// It is a terminal ([`is_terminal`]), such as the window of another program.
        terminal: bool,
    },
}

/// Looks up what stands behind `port`, without opening it. `listed`: [`list_ports`].
pub fn port_state(port: &str, listed: &[PortInfo]) -> PortState {
    if listed.iter().any(|p| p.name == port) {
        return PortState::Listed;
    }
    let path = Path::new(port);
    // `/net/<host>/..` connects to that host as soon as it is looked up, and `..` may lead there.
    // A relative path would depend on the folder RAK was started in.
    if port.chars().count() > PORT_NAME_MAX
        || port.chars().any(crate::text::hidden_char)
        || !path.is_absolute()
        || path.components().any(|c| c == Component::ParentDir)
        || crate::service::on_automount(path)
        || is_detour_to_terminal(path)
    {
        return PortState::NoDevice;
    }
    let Ok(device) = std::fs::canonicalize(path) else {
        return PortState::Unlisted { device: None, terminal: is_terminal(path) };
    };
    if !device.starts_with("/dev") || !is_char_device(&device) {
        return PortState::NoDevice;
    }
    PortState::Unlisted { terminal: is_terminal(&device), device: Some(device.to_string_lossy().into_owned()) }
}

/// Whether `path` names a terminal by a detour: to its folder (`/proc/self/root/dev/pts/3`), or
/// by the number of a program (`/proc/4242/fd/0`). Then the name does not tell that it is one
/// ([`is_terminal`]), and a yes would count for good although the number goes to another program
/// later. A link with a name of its own is none.
fn is_detour_to_terminal(path: &Path) -> bool {
    let (Some(folder), Some(name)) = (path.parent(), path.file_name()) else { return false };
    !is_terminal(path) && std::fs::canonicalize(folder).is_ok_and(|f| f.starts_with("/proc") || is_terminal(&f.join(name)))
}

#[cfg(unix)]
fn is_char_device(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(path).is_ok_and(|m| m.file_type().is_char_device())
}

/// Windows has no device files; its port names are checked by `settings::serial_port_ok`.
#[cfg(not(unix))]
fn is_char_device(_: &Path) -> bool {
    false
}

/// Whether the device file `path` is a terminal by its name: a pseudo terminal (Linux
/// `/dev/pts/3`, macOS `/dev/ttys003`, the old `/dev/ttyp0`), a text console (`/dev/tty1`,
/// `/dev/console`) or the program's own (`/dev/tty`, `/dev/stdin`, `/dev/fd/0`), which is another
/// one at the next start. The number of a pseudo terminal goes to another program once it is
/// closed. Serial ports have other names (`ttyUSB0`, `tty.usbserial`).
pub fn is_terminal(path: &Path) -> bool {
    // Without `//` and `/./`.
    let path: PathBuf = path.components().collect();
    let mut parts = path.components();
    // macOS ignores the case of the folder's name (but not of the names in it).
    let in_dev = parts.next() == Some(Component::RootDir)
        && matches!(parts.next(), Some(Component::Normal(folder)) if folder.eq_ignore_ascii_case("dev"));
    if !in_dev {
        return false;
    }
    let name = parts.as_path();
    if name.starts_with("pts") || name.starts_with("fd") {
        return true;
    }
    let Some(name) = name.to_str() else { return false };
    let Some(rest) = name.strip_prefix("tty") else { return matches!(name, "console" | "stdin" | "stdout" | "stderr") };
    let number = rest.strip_prefix(|c: char| c.is_ascii_lowercase()).unwrap_or(rest);
    rest.is_empty() || (!number.is_empty() && number.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    #[test]
    fn list_ports_on_macos_only_cu() {
        assert!(super::list_ports().iter().all(|p| !p.name.starts_with("/dev/tty.")));
    }
}

#[cfg(test)]
mod linux_tests {
    use super::shown_on_linux;

    #[test]
    fn linux_picker_shows_usb_acm_and_builtin_ports() {
        for n in ["/dev/ttyUSB0", "/dev/ttyUSB12", "/dev/ttyACM0", "/dev/ttyS0", "/dev/ttyS31"] {
            assert!(shown_on_linux(n), "{n}");
        }
        for n in ["/dev/tty0", "/dev/tty", "/dev/ttyS", "/dev/rfcomm0", "/dev/ttyAMA0", "/dev/ttyUSB0x", "/dev/pts/1", "ttyUSB0"] {
            assert!(!shown_on_linux(n), "{n}");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn list_ports_on_linux_only_shows_known_devices() {
        assert!(super::list_ports().iter().all(|p| shown_on_linux(&p.name)));
    }
}

#[cfg(all(test, unix))]
mod state_tests {
    use super::*;
    use serialport::{SerialPort, TTYPort};

    fn listed(names: &[&str]) -> Vec<PortInfo> {
        names.iter().map(|n| PortInfo { name: (*n).into(), label: None }).collect()
    }

    #[test]
    fn a_listed_port_is_known_by_its_name() {
        assert_eq!(port_state("/dev/ttyUSB0", &listed(&["/dev/ttyACM0", "/dev/ttyUSB0"])), PortState::Listed);
        assert_eq!(
            port_state("/dev/ttyUSB1", &listed(&["/dev/ttyUSB0"])),
            PortState::Unlisted { device: None, terminal: false },
            "an unplugged adapter"
        );
    }

    #[test]
    fn a_terminal_is_recognised_also_behind_a_link() {
        let (_master, slave) = TTYPort::pair().unwrap();
        let name = slave.name().unwrap();
        let terminal = PortState::Unlisted { device: Some(name.clone()), terminal: true };
        assert_eq!(port_state(&name, &[]), terminal);
        // socat's `link=` makes such a link, often outside /dev.
        let dir = tempfile::tempdir().unwrap();
        let link = dir.path().join("vmodem0");
        std::os::unix::fs::symlink(&name, &link).unwrap();
        assert_eq!(port_state(link.to_str().unwrap(), &[]), terminal);
    }

    #[test]
    fn another_device_is_named() {
        let state = port_state("/dev/null", &[]);
        assert_eq!(state, PortState::Unlisted { device: Some("/dev/null".into()), terminal: false });
    }

    #[test]
    fn files_pipes_and_folders_are_no_port() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        let pipe = dir.path().join("pipe");
        let c = std::ffi::CString::new(pipe.to_str().unwrap()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        for p in [file.as_path(), &pipe, dir.path(), Path::new("/dev"), Path::new("/etc/passwd")] {
            assert_eq!(port_state(p.to_str().unwrap(), &[]), PortState::NoDevice, "{}", p.display());
        }
    }

    #[test]
    fn paths_that_are_not_looked_up() {
        let long = format!("/dev/{}", "x".repeat(PORT_NAME_MAX));
        for p in ["/net/host.example/x", "/Network/Servers/host.example/x", "/x/../net/host.example/x", "/dev/tty\u{202E}USB0", &long]
        {
            assert_eq!(port_state(p, &[]), PortState::NoDevice, "{p}");
        }
        // The longest name udev can make.
        let by_id = format!("/dev/serial/by-id/{}", "x".repeat(255));
        assert_eq!(port_state(&by_id, &[]), PortState::Unlisted { device: None, terminal: false });
    }

    /// A yes to a terminal named by its number counts for one connect; by a detour to its
    /// folder it would count for good.
    #[test]
    fn a_terminal_has_no_other_name_by_a_detour() {
        let (_master, slave) = TTYPort::pair().unwrap();
        let name = slave.name().unwrap();
        let (folder, number) = name.rsplit_once('/').unwrap();
        let dir = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(folder, dir.path().join("t")).unwrap();
        let mut detours = vec![
            format!("{}/t/{number}", dir.path().display()),
            // Relative: the folder of an app started from the Finder is `/`.
            name.trim_start_matches('/').to_string(),
            "ttyUSB0".to_string(),
        ];
        if cfg!(target_os = "linux") {
            detours.push(format!("/proc/self/root{name}"));
            // Nothing there now, so the question could not even say that it is a terminal.
            detours.push("/proc/self/root/dev/pts/987654".into());
            detours.push("/proc/self/fd/987654".into());
        }
        for p in detours {
            assert_eq!(port_state(&p, &[]), PortState::NoDevice, "{p}");
        }
    }

    #[test]
    fn terminals_by_name() {
        for t in [
            "/dev/pts/0",
            "/dev//pts/./12",
            "/dev/tty",
            "/dev/tty1",
            "/dev/ttys003",
            "/Dev/ttys003",
            "/dev/ttyp0",
            "/dev/ttyqf",
            "/dev/console",
            "/dev/stdin",
            "/dev/fd/0",
        ] {
            assert!(is_terminal(Path::new(t)), "{t}");
        }
        for p in [
            "/dev/ttyUSB0",
            "/dev/ttyACM0",
            "/dev/ttyS0",
            "/dev/ttyAMA0",
            "/dev/ttymxc0",
            "/dev/tty.usbserial-1420",
            "/dev/cu.usbserial-1420",
            "/dev/rfcomm0",
            "/dev/myrouter",
            "/dev/serial/by-id/usb-FTDI-if00-port0",
            "/tmp/vmodem0",
            "ttyUSB0",
        ] {
            assert!(!is_terminal(Path::new(p)), "{p}");
        }
    }
}
