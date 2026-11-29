//! Pure helpers: account parsing, size limits and the IronRDP connector configuration.

use ironrdp_connector::{BitmapConfig, Config, Credentials, DesktopSize};
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType};
use ironrdp_pdu::rdp::capability_sets::{BitmapCodecs, MajorPlatformType, RailSupportLevel};
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};

use super::RdpParams;

/// DisplayControl limits (MS-RDPEDISP 2.2.2.2.1).
pub const MIN_SIZE: u32 = 200;
pub const MAX_SIZE: u32 = 8192;

/// Desktop scale factors Windows offers.
const SCALES: [u32; 7] = [100, 125, 150, 175, 200, 250, 300];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub username: String,
    pub domain: Option<String>,
}

/// `DOMAIN\user` → user + domain. A UPN (`user@domain`) and anything without a non-empty
/// part on both sides of the backslash stays one username.
pub fn split_account(user: &str) -> Account {
    let user = user.trim();
    match user.split_once('\\') {
        Some((d, u)) if !d.is_empty() && !u.is_empty() => {
            Account { username: u.to_string(), domain: Some(d.to_string()) }
        }
        _ => Account { username: user.to_string(), domain: None },
    }
}

/// Even width, both sides within the DisplayControl limits.
pub fn clamp_size(width: u32, height: u32) -> (u16, u16) {
    let w = width.clamp(MIN_SIZE, MAX_SIZE) & !1;
    let h = height.clamp(MIN_SIZE, MAX_SIZE);
    (w as u16, h as u16)
}

/// The nearest Windows scale factor for a `devicePixelRatio`.
pub fn scale_factor(device_pixel_ratio: f64) -> u32 {
    if !device_pixel_ratio.is_finite() {
        return 100;
    }
    let want = device_pixel_ratio * 100.0;
    SCALES
        .iter()
        .copied()
        .min_by(|a, b| (f64::from(*a) - want).abs().total_cmp(&(f64::from(*b) - want).abs()))
        .unwrap_or(100)
}

/// Connector configuration: NLA (CredSSP) only, no plain TLS or standard RDP security.
pub fn build_config(p: &RdpParams, account: &Account, password: &str, size: (u16, u16), scale: u32) -> Config {
    Config {
        desktop_size: DesktopSize { width: size.0, height: size.1 },
        monitor_layout: None,
        desktop_scale_factor: scale,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: false,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        credentials: Credentials::UsernamePassword {
            username: account.username.clone(),
            password: password.to_string(),
        },
        domain: account.domain.clone(),
        client_build: 0,
        client_name: "RemoteManager".to_owned(),
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0,
        connection_type: ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: Some(BitmapConfig {
            lossy_compression: false,
            color_depth: u32::from(p.color_depth),
            codecs: BitmapCodecs(Vec::new()),
        }),
        dig_product_id: String::new(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: RailSupportLevel::empty(),
        platform: MajorPlatformType::WINDOWS,
        hardware_id: None,
        request_data: None,
        autologon: false,
        enable_audio_playback: false,
        enable_audio_capture: false,
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        compression_type: None,
        enable_server_pointer: false,
        pointer_software_rendering: true,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rdp::RdpParams;
    use rm_vault::RdpResolution;

    fn acc(username: &str, domain: Option<&str>) -> Account {
        Account { username: username.into(), domain: domain.map(Into::into) }
    }

    #[test]
    fn split_account_domain_backslash() {
        assert_eq!(split_account("CORP\\alice"), acc("alice", Some("CORP")));
    }

    #[test]
    fn split_account_upn_unchanged() {
        assert_eq!(split_account("alice@corp.local"), acc("alice@corp.local", None));
    }

    #[test]
    fn split_account_plain() {
        assert_eq!(split_account("alice"), acc("alice", None));
        assert_eq!(split_account("  alice "), acc("alice", None));
    }

    #[test]
    fn split_account_trailing_backslash() {
        assert_eq!(split_account("CORP\\"), acc("CORP\\", None));
        assert_eq!(split_account("\\alice"), acc("\\alice", None));
    }

    #[test]
    fn clamp_size_odd_width() {
        assert_eq!(clamp_size(1921, 1080), (1920, 1080));
    }

    #[test]
    fn clamp_size_too_small() {
        assert_eq!(clamp_size(150, 100), (200, 200));
        assert_eq!(clamp_size(0, 0), (200, 200));
    }

    #[test]
    fn clamp_size_too_large() {
        assert_eq!(clamp_size(10_000, 9_000), (8192, 8192));
        assert_eq!(clamp_size(u32::MAX, u32::MAX), (8192, 8192));
    }

    #[test]
    fn scale_factor_rounds() {
        assert_eq!(scale_factor(1.0), 100);
        assert_eq!(scale_factor(1.25), 125);
        assert_eq!(scale_factor(1.4), 150);
        assert_eq!(scale_factor(3.5), 300);
        assert_eq!(scale_factor(0.5), 100);
        assert_eq!(scale_factor(f64::NAN), 100);
    }

    fn params() -> RdpParams {
        RdpParams {
            host: "dc01".into(),
            port: 3389,
            username: "CORP\\alice".into(),
            password: None,
            resolution: RdpResolution::Fit,
            color_depth: 24,
            clipboard: true,
            session_id: None,
        }
    }

    #[test]
    fn build_config_is_nla_only() {
        let p = params();
        let a = split_account(&p.username);
        let c = build_config(&p, &a, "pw", (1280, 720), 125);
        assert!(!c.enable_tls);
        assert!(c.enable_credssp);
        assert!(!c.enable_standard_rdp_security);
        assert_eq!(c.domain.as_deref(), Some("CORP"));
        assert_eq!((c.desktop_size.width, c.desktop_size.height), (1280, 720));
        assert_eq!(c.desktop_scale_factor, 125);
        assert_eq!(c.bitmap.as_ref().map(|b| b.color_depth), Some(24));
        assert_eq!(c.client_name, "RemoteManager");
        match &c.credentials {
            ironrdp_connector::Credentials::UsernamePassword { username, .. } => assert_eq!(username, "alice"),
            _ => panic!("expected username/password"),
        }
    }
}
