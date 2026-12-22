//! Pure helpers: account parsing, size limits and the IronRDP connector configuration.

use ironrdp_connector::{AudioPlaybackMode, BitmapConfig, Config, Credentials, DesktopSize};
use ironrdp_pdu::gcc::{ConnectionType, KeyboardType, RdpVersion};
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
        Some((d, u)) if !d.is_empty() && !u.is_empty() => Account { username: u.to_string(), domain: Some(d.to_string()) },
        _ => Account { username: user.to_string(), domain: None },
    }
}

/// A desktop size the server chose (Demand Active, on connect and on every reactivation):
/// both sides 1..=[`MAX_SIZE`]. The image is `width * height * 4` bytes, so a hostile server
/// could otherwise make RAK allocate up to 16 GiB, and a failed allocation aborts the process.
pub fn server_size_ok(width: u16, height: u16) -> bool {
    (1..=MAX_SIZE).contains(&u32::from(width)) && (1..=MAX_SIZE).contains(&u32::from(height))
}

/// Even width, both sides within the DisplayControl limits.
pub fn clamp_size(width: u32, height: u32) -> (u16, u16) {
    let w = width.clamp(MIN_SIZE, MAX_SIZE) & !1;
    let h = height.clamp(MIN_SIZE, MAX_SIZE);
    (w as u16, h as u16)
}

/// Desktop size for a connect or resize: "fit" = tab size (CSS pixels) × `devicePixelRatio`,
/// "fixed" = the stored size; both within the DisplayControl limits.
pub fn desktop_size(resolution: rm_vault::RdpResolution, css_w: u32, css_h: u32, dpr: f64) -> (u16, u16) {
    match resolution {
        rm_vault::RdpResolution::Fixed { width, height } => clamp_size(u32::from(width), u32::from(height)),
        rm_vault::RdpResolution::Fit => {
            let dpr = if dpr.is_finite() && dpr > 0.0 { dpr.min(8.0) } else { 1.0 };
            let px = |v: u32| (f64::from(v) * dpr).round() as u32;
            clamp_size(px(css_w), px(css_h))
        }
    }
}

/// The nearest Windows scale factor for a `devicePixelRatio`.
pub fn scale_factor(device_pixel_ratio: f64) -> u32 {
    if !device_pixel_ratio.is_finite() {
        return 100;
    }
    let want = device_pixel_ratio * 100.0;
    SCALES.iter().copied().min_by(|a, b| (f64::from(*a) - want).abs().total_cmp(&(f64::from(*b) - want).abs())).unwrap_or(100)
}

/// Largest message of a static channel (CLIPRDR). IronRDP has no limit of its own and would
/// collect up to 4 GiB. A larger clipboard text ends the session, so this is far above the
/// 4 MiB [`crate::rdp::clipboard::MAX_CLIP_BYTES`] that RAK takes over.
const MAX_STATIC_MESSAGE: usize = 64 << 20;

/// Largest DRDYNVC PDU and Display Control message. The protocol keeps the PDUs at 1600 bytes,
/// and the server's only Display Control message has 20. A larger PDU ends the session, a larger
/// Display Control message closes that channel (no more resizing).
const MAX_DYNAMIC_MESSAGE: usize = 64 << 10;

/// The Display Control client with a limit for its messages, see [`MAX_DYNAMIC_MESSAGE`].
pub struct DisplayControl(pub ironrdp_displaycontrol::client::DisplayControlClient);

ironrdp_core::impl_as_any!(DisplayControl);

impl ironrdp_dvc::DvcProcessor for DisplayControl {
    fn channel_name(&self) -> &str {
        self.0.channel_name()
    }

    fn max_message_size(&self) -> Option<usize> {
        Some(MAX_DYNAMIC_MESSAGE)
    }

    fn start(&mut self, channel_id: u32) -> ironrdp_pdu::PduResult<Vec<ironrdp_dvc::DvcMessage>> {
        self.0.start(channel_id)
    }

    fn process(&mut self, channel_id: u32, payload: &[u8]) -> ironrdp_pdu::PduResult<Vec<ironrdp_dvc::DvcMessage>> {
        self.0.process(channel_id, payload)
    }

    fn close(&mut self, channel_id: u32) {
        self.0.close(channel_id);
    }
}

impl ironrdp_dvc::DvcClientProcessor for DisplayControl {}

/// Static channels for a new connector: DRDYNVC with DisplayControl (dynamic resolution),
/// and CLIPRDR (text clipboard) only if the session shares the clipboard. Called for every
/// connection attempt; all attempts feed the same queue.
pub fn channel_setup(clip: Option<crate::rdp::clipboard::ClipQueue>) -> crate::rdp::connect::ChannelSetup {
    std::sync::Arc::new(move |mut c: ironrdp_connector::ClientConnector| {
        c.static_channels.set_max_message_size(MAX_STATIC_MESSAGE);
        let display = DisplayControl(ironrdp_displaycontrol::client::DisplayControlClient::new(|_caps| Ok(Vec::new())));
        let c = c.with_static_channel(
            ironrdp_dvc::DrdynvcClient::new().with_max_transport_message_size(MAX_DYNAMIC_MESSAGE).with_dynamic_channel(display),
        );
        match &clip {
            Some(q) => c.with_static_channel(ironrdp_cliprdr::CliprdrClient::new(Box::new(crate::rdp::clipboard::ClipBridge::new(
                crate::rdp::clipboard::SystemClipboard,
                q.clone(),
            )))),
            None => c,
        }
    })
}

/// Connector configuration: NLA (CredSSP) only, no plain TLS or standard RDP security.
#[expect(deprecated, reason = "`enable_audio_playback` still has to be set; `audio_playback_mode` decides")]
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
        credentials: Credentials::UsernamePassword { username: account.username.clone(), password: password.to_string() },
        domain: account.domain.clone(),
        client_build: 0,
        client_name: "RAK".to_owned(),
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: p.keyboard_layout,
        connection_type: ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: Some(BitmapConfig {
            lossy_compression: false,
            color_depth: u32::from(p.color_depth),
            codecs: BitmapCodecs(Vec::new()),
            drawing_orders: false,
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
        redirect_multiple_audio_devices: false,
        audio_playback_mode: Some(AudioPlaybackMode::Disabled),
        performance_flags: PerformanceFlags::default(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        dynamic_time_zone: None,
        compression_type: None,
        enable_server_pointer: false,
        pointer_software_rendering: true,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: false,
        rdp_version: RdpVersion::V5_PLUS,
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
    fn server_size_is_bounded() {
        assert!(server_size_ok(1, 1));
        assert!(server_size_ok(1920, 1080));
        assert!(server_size_ok(8192, 8192));
        assert!(!server_size_ok(0, 1080));
        assert!(!server_size_ok(1920, 0));
        assert!(!server_size_ok(8193, 1080));
        assert!(!server_size_ok(1920, 8193));
        assert!(!server_size_ok(u16::MAX, u16::MAX));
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
            keyboard_layout: 0x0407,
            vm_id: None,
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
        assert_eq!(c.client_name, "RAK");
        assert_eq!(c.keyboard_layout, 0x0407, "client layout goes to the server");
        match &c.credentials {
            ironrdp_connector::Credentials::UsernamePassword { username, .. } => assert_eq!(username, "alice"),
            _ => panic!("expected username/password"),
        }
    }
}

#[cfg(test)]
pub(crate) mod channel_tests_support {
    pub(crate) use super::channel_tests::connector;
}

#[cfg(test)]
mod channel_tests {
    use super::*;

    pub(crate) fn connector(clipboard: bool) -> ironrdp_connector::ClientConnector {
        let setup = channel_setup(clipboard.then(crate::rdp::clipboard::ClipQueue::default));
        setup(ironrdp_connector::ClientConnector::new(
            build_config(
                &crate::rdp::RdpParams {
                    host: "h".into(),
                    port: 3389,
                    username: "u".into(),
                    password: None,
                    resolution: rm_vault::RdpResolution::Fit,
                    color_depth: 32,
                    clipboard,
                    session_id: None,
                    keyboard_layout: 0,
                    vm_id: None,
                },
                &split_account("u"),
                "",
                (1024, 768),
                100,
            ),
            "127.0.0.1:1".parse().unwrap(),
        ))
    }

    #[test]
    fn display_control_channel_is_registered() {
        let c = connector(false);
        assert!(c.static_channels.get_by_type::<ironrdp_dvc::DrdynvcClient>().is_some());
    }

    /// A static channel chunk: total length, flags (1 = first, 2 = last), data.
    fn chunk(total: usize, flags: u32, data: &[u8]) -> Vec<u8> {
        [&(total as u32).to_le_bytes()[..], &flags.to_le_bytes(), data].concat()
    }

    #[test]
    fn clipboard_messages_are_bounded() {
        let mut c = connector(true);
        let clip = c.static_channels.get_by_type_mut::<ironrdp_cliprdr::CliprdrClient>().unwrap();
        assert!(clip.process(&chunk(MAX_STATIC_MESSAGE, 1, &[0; 1600])).is_ok());
        let mut c = connector(true);
        let clip = c.static_channels.get_by_type_mut::<ironrdp_cliprdr::CliprdrClient>().unwrap();
        assert!(clip.process(&chunk(MAX_STATIC_MESSAGE + 1, 1, &[0; 1600])).is_err());
    }

    /// The Display Control client's state: `None` = its channel is not open, `Some(true)` = it
    /// has the server's capabilities.
    fn display_ready(dvc: &ironrdp_svc::StaticVirtualChannel) -> Option<bool> {
        let client = dvc.channel_processor_downcast_ref::<ironrdp_dvc::DrdynvcClient>().unwrap();
        client.get_dvc::<DisplayControl>().map(|d| d.processor().0.ready())
    }

    #[test]
    fn dynamic_channel_messages_are_bounded() {
        let whole = |pdu: &[&[u8]]| {
            let pdu = pdu.concat();
            chunk(pdu.len(), 3, &pdu)
        };
        let limit = MAX_DYNAMIC_MESSAGE as u32;
        for (announced, accepted) in [(limit, true), (limit + 1, false), (0xffff_0000, false)] {
            let mut c = connector(false);
            let dvc = c.static_channels.get_by_type_mut::<ironrdp_dvc::DrdynvcClient>().unwrap();
            dvc.process(&whole(&[&[0x50, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0]])).unwrap(); // capabilities, version 2
            dvc.process(&whole(&[&[0x10, 3], b"Microsoft::Windows::RDS::DisplayControl\0"])).unwrap(); // create channel 3

            // The server's capabilities (type 5, length 20) in two parts: accepted.
            let caps = [5u32, 20, 1, 1920, 1080].map(u32::to_le_bytes).concat();
            dvc.process(&whole(&[&[0x20, 3, 20], &caps[..8]])).unwrap();
            dvc.process(&whole(&[&[0x30, 3], &caps[8..]])).unwrap();
            assert_eq!(display_ready(dvc), Some(true), "the session finds it by this type");

            // A "first" PDU that announces a message. Too large: the client closes the channel
            // before anything is collected and drops what the server still sends on it.
            let reply = dvc.process(&whole(&[&[0x28, 3], &announced.to_le_bytes(), &[0; 8]])).unwrap();
            let reply = ironrdp_svc::client_encode_svc_messages(reply, 1004, 1001).unwrap();
            if accepted {
                assert!(reply.is_empty());
                assert_eq!(display_ready(dvc), Some(true));
            } else {
                assert!(reply.ends_with(&[0x40, 3]), "close PDU for channel 3: {reply:02x?}");
                assert_eq!(display_ready(dvc), None);
                assert!(dvc.process(&whole(&[&[0x30, 3], &[0; 1000]])).unwrap().is_empty());
            }

            // The carrier message itself: refused, which ends the session.
            assert!(dvc.process(&chunk(MAX_DYNAMIC_MESSAGE + 1, 1, &[0x30, 3])).is_err());
        }
    }
}

#[cfg(test)]
mod size_tests {
    use super::*;
    use rm_vault::RdpResolution;

    #[test]
    fn desktop_size_fit_uses_device_pixels() {
        assert_eq!(desktop_size(RdpResolution::Fit, 960, 540, 2.0), (1920, 1080));
        assert_eq!(desktop_size(RdpResolution::Fit, 1001, 700, 1.25), (1250, 875));
        assert_eq!(desktop_size(RdpResolution::Fit, 800, 600, f64::NAN), (800, 600));
        assert_eq!(desktop_size(RdpResolution::Fit, 50, 50, 1.0), (200, 200));
    }

    #[test]
    fn desktop_size_fixed_ignores_tab() {
        let fixed = RdpResolution::Fixed { width: 1280, height: 720 };
        assert_eq!(desktop_size(fixed, 300, 200, 2.0), (1280, 720));
    }
}

#[cfg(test)]
mod clip_channel_tests {
    use super::channel_tests_support::connector;

    #[test]
    fn disabled_clipboard_registers_no_channel() {
        assert!(connector(false).static_channels.get_by_type::<ironrdp_cliprdr::CliprdrClient>().is_none());
        assert!(connector(true).static_channels.get_by_type::<ironrdp_cliprdr::CliprdrClient>().is_some());
    }
}
