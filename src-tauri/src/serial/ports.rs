//! The serial ports of this PC, for the port picker.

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
