//! The serial ports of this PC, for the port picker.

use serialport::SerialPortType;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortInfo {
    pub name: String,
    /// USB manufacturer and product, when the port is a USB adapter.
    pub label: Option<String>,
}

/// All ports, sorted by name. On macOS only `/dev/cu.*` (the `tty.*` twins wait for carrier).
pub fn list_ports() -> Vec<PortInfo> {
    let mut v: Vec<PortInfo> = serialport::available_ports()
        .unwrap_or_default()
        .into_iter()
        .filter(|p| !(cfg!(target_os = "macos") && p.port_name.starts_with("/dev/tty.")))
        .map(|p| {
            let label = match p.port_type {
                SerialPortType::UsbPort(u) => {
                    let s = [u.manufacturer, u.product].into_iter().flatten().filter(|s| !s.trim().is_empty()).collect::<Vec<_>>().join(" ");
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
