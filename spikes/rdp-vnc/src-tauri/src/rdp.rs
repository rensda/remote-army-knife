//! Throwaway: IronRDP client that streams changed rectangles to a canvas.
//! Certificate is NOT verified here (prototype only; the product does TOFU).


use std::time::Instant;

use anyhow::{anyhow, Context};
use ironrdp_connector::{ClientConnector, ConnectionOutcome, Credentials, DesktopSize, ServerName};
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::gcc::KeyboardType;
use ironrdp_pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use serde::Deserialize;
use tauri::ipc::{Channel, InvokeResponseBody};
use ironrdp_tokio::FramedWrite as _;
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::frames::{rect_packet, Stats};

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum InputEvent {
    Move { x: u16, y: u16 },
    Button { button: u8, down: bool },
    Wheel { delta: i16 },
    Key { scancode: u16, keysym: u32, down: bool },
    Unicode { ch: char, down: bool },
}

struct NoNetwork;

impl ironrdp_tokio::NetworkClient for NoNetwork {
    async fn send(
        &mut self,
        _request: &ironrdp_connector::sspi::generator::NetworkRequest,
    ) -> ironrdp_connector::ConnectorResult<Vec<u8>> {
        Err(ironrdp_connector::general_err!("no network client (Kerberos not supported in the spike)"))
    }
}

fn config(user: String, password: String, domain: Option<String>, width: u16, height: u16) -> ironrdp_connector::Config {
    ironrdp_connector::Config {
        desktop_size: DesktopSize { width, height },
        monitor_layout: None,
        desktop_scale_factor: 0,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: false, // NLA only
        enable_credssp: true,
        enable_standard_rdp_security: false,
        credentials: Credentials::UsernamePassword { username: user, password },
        domain,
        client_build: 0,
        client_name: "rdp-spike".to_owned(),
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: 0,
        connection_type: ironrdp_pdu::gcc::ConnectionType::Lan,
        ime_file_name: String::new(),
        bitmap: None,
        dig_product_id: String::new(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".to_owned(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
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

/// Connect (TLS + CredSSP/NLA) and run the session until it ends.
pub async fn run(
    host: String,
    port: u16,
    user: String,
    password: String,
    domain: Option<String>,
    width: u16,
    height: u16,
    frames: Channel<InvokeResponseBody>,
    status: Channel<String>,
    mut input: mpsc::UnboundedReceiver<InputEvent>,
) -> anyhow::Result<()> {
    let t0 = Instant::now();
    let tcp = TcpStream::connect((host.as_str(), port)).await.context("TCP connect")?;
    let client_addr = tcp.local_addr()?;
    let mut framed = ironrdp_tokio::TokioFramed::new(tcp);
    let mut connector = ClientConnector::new(config(user, password, domain, width, height), client_addr);

    let should_upgrade = ironrdp_tokio::connect_begin(&mut framed, &mut connector).await.context("connect begin")?;
    let tcp = framed.into_inner_no_leftover();
    let (tls, cert) = ironrdp_tls::upgrade(tcp, &host).await.context("TLS upgrade")?;
    let public_key = ironrdp_tls::extract_tls_server_public_key(&cert)
        .ok_or_else(|| anyhow!("no server public key"))?
        .to_owned();
    let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
    let mut framed = ironrdp_tokio::TokioFramed::new(tls);
    let outcome = ironrdp_tokio::connect_finalize(
        upgraded,
        connector,
        &mut framed,
        &mut NoNetwork,
        ServerName::new(host.clone()),
        public_key,
        None,
    )
    .await
    .context("connect finalize (NLA)")?;
    let result = match outcome {
        ConnectionOutcome::Connected(r) => r,
        _ => return Err(anyhow!("server redirection not supported in the spike")),
    };
    let _ = status.send(format!(
        "connected in {} ms, desktop {}x{}",
        t0.elapsed().as_millis(),
        result.desktop_size.width,
        result.desktop_size.height
    ));

    let mut image = DecodedImage::new(PixelFormat::RgbA32, result.desktop_size.width, result.desktop_size.height);
    let mut stage: ActiveStage = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();
    let mut db = Database::new();
    let mut stats = Stats::new(status.clone(), "rdp");

    loop {
        tokio::select! {
            pdu = framed.read_pdu() => {
                let (action, payload) = pdu.context("read pdu")?;
                let outputs = stage.process(&mut image, action, &payload, framed.last_read_at()).context("process")?;
                for out in outputs {
                    match out {
                        ActiveStageOutput::ResponseFrame(frame) => framed.write_all(&frame).await?,
                        ActiveStageOutput::GraphicsUpdate(r) => {
                            let (x, y) = (r.left, r.top);
                            let (w, h) = (r.right - r.left + 1, r.bottom - r.top + 1);
                            let pkt = rect_packet(image.data(), image.width(), x, y, w, h);
                            stats.frame(pkt.len());
                            let _ = frames.send(InvokeResponseBody::Raw(pkt));
                        }
                        ActiveStageOutput::Terminate(_) => return Ok(()),
                        _ => {}
                    }
                }
            }
            ev = input.recv() => {
                let Some(ev) = ev else { return Ok(()) };
                let op = match ev {
                    InputEvent::Move { x, y } => Operation::MouseMove(MousePosition { x, y }),
                    InputEvent::Button { button, down } => {
                        let b = match button { 0 => MouseButton::Left, 1 => MouseButton::Middle, _ => MouseButton::Right };
                        if down { Operation::MouseButtonPressed(b) } else { Operation::MouseButtonReleased(b) }
                    }
                    InputEvent::Wheel { delta } => Operation::WheelRotations(WheelRotations { is_vertical: true, rotation_units: delta }),
                    InputEvent::Key { scancode, down, .. } => {
                        let sc = Scancode::from_u8(scancode > 0xff, (scancode & 0xff) as u8);
                        if down { Operation::KeyPressed(sc) } else { Operation::KeyReleased(sc) }
                    }
                    InputEvent::Unicode { ch, down } => if down { Operation::UnicodeKeyPressed(ch) } else { Operation::UnicodeKeyReleased(ch) },
                };
                let events = db.apply([op]);
                for out in stage.process_fastpath_input(&mut image, &events)? {
                    if let ActiveStageOutput::ResponseFrame(frame) = out {
                        framed.write_all(&frame).await?;
                    }
                }
            }
        }
    }
}

