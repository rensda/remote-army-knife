//! Authentication order: stored key / agent / stored password first, then up to three
//! rounds of asking the user (password or the server's keyboard-interactive prompts).

use std::sync::Arc;

use russh::client::{AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg};
use russh::{MethodKind, MethodSet};
use zeroize::Zeroizing;

use rm_vault::{Auth, Secret};

use super::client::{ClientHandler, ConnectParams, CredentialKind, CredentialRequest, SshError, SshUi};
use super::key;

pub const MAX_ATTEMPTS: u8 = 3;

/// Questions a server may ask at once. Each becomes an input field, and one message has room for
/// 52,000, which can hold up the window for minutes. Real servers ask one to three.
const MAX_PROMPTS: usize = 32;

type H = Handle<ClientHandler>;

fn proto(e: russh::Error) -> SshError {
    SshError::Protocol(e.to_string())
}

struct Ctx<'a> {
    user: String,
    can_save: bool,
    ui: &'a dyn SshUi,
    methods: MethodSet,
    /// A real credential was rejected at least once.
    failures: u32,
    /// The attempt the user was last asked the server's own questions in; 0: not yet.
    asked: u8,
}

impl Ctx<'_> {
    /// Remember which methods the server still offers. Some servers answer a failed
    /// attempt with an empty list; that must not make us give up on methods it offered.
    fn note(&mut self, r: &AuthResult) {
        if let AuthResult::Failure { remaining_methods, .. } = r {
            self.failures += 1;
            self.set_methods(remaining_methods.clone());
        }
    }
    fn set_methods(&mut self, m: MethodSet) {
        if !m.is_empty() {
            self.methods = m;
        }
    }
    fn offers(&self, m: MethodKind) -> bool {
        self.methods.contains(&m)
    }
}

pub(crate) async fn authenticate(h: &mut H, p: &ConnectParams, ui: &dyn SshUi) -> Result<(), SshError> {
    let mut ctx =
        Ctx { user: p.username.clone(), can_save: p.can_save, ui, methods: MethodSet::from(&[][..]), failures: 0, asked: 0 };
    match run(h, p, &mut ctx).await {
        // Servers drop the connection after too many wrong attempts (MaxAuthTries).
        Err(SshError::Protocol(_)) if ctx.failures > 0 => Err(SshError::AuthFailed),
        other => other,
    }
}

async fn run(h: &mut H, p: &ConnectParams, ctx: &mut Ctx<'_>) -> Result<(), SshError> {
    // "none" tells us which methods the server offers (and rarely just succeeds).
    let r = h.authenticate_none(ctx.user.clone()).await.map_err(proto)?;
    if r.success() {
        return Ok(());
    }
    if let AuthResult::Failure { remaining_methods, .. } = &r {
        ctx.set_methods(remaining_methods.clone());
    }

    match &p.auth {
        Auth::Key { private_key, passphrase } => {
            if ctx.offers(MethodKind::PublicKey) {
                let key = load_key(private_key, passphrase.as_ref(), ctx).await?;
                let hash = rsa_hash(h, p.legacy).await;
                let r = h
                    .authenticate_publickey(ctx.user.clone(), PrivateKeyWithHashAlg::new(Arc::new(key), hash))
                    .await
                    .map_err(proto)?;
                if r.success() {
                    return Ok(());
                }
                ctx.note(&r);
            }
        }
        Auth::Agent => {
            if ctx.offers(MethodKind::PublicKey) && agent_auth(h, ctx, p.legacy).await? {
                return Ok(());
            }
        }
        Auth::Password { password } if !password.is_empty() && try_password(h, ctx, password.expose()).await? => {
            return Ok(());
        }
        _ => {}
    }

    prompt_rounds(h, ctx).await
}

/// What an RSA key signs with (other keys ignore it): the best that the server names, even if that is
/// SHA-1 (`None`). A server that names nothing usually takes SHA-256. One that knows only SHA-1, such as
/// an old switch or OpenSSH before 7.2, needs `legacy`, the session's switch for outdated algorithms.
async fn rsa_hash(h: &H, legacy: bool) -> Option<HashAlg> {
    match h.best_supported_rsa_hash().await.ok().flatten() {
        Some(named) => named,
        None if legacy => None,
        None => Some(HashAlg::Sha256),
    }
}

/// Decode the private key; ask for the passphrase when it is missing or wrong.
async fn load_key(text: &Secret, stored: Option<&Secret>, ctx: &Ctx<'_>) -> Result<PrivateKey, SshError> {
    if let Some(k) = key::decode(text, stored.map(|s| Zeroizing::new(s.expose().to_string()))).await? {
        return Ok(k);
    }
    for attempt in 1..=MAX_ATTEMPTS {
        let req = CredentialRequest { kind: CredentialKind::Passphrase, attempt, can_save: false };
        let reply = ctx.ui.credentials(req).await.ok_or(SshError::Cancelled)?;
        let pass = reply.values.first().cloned().unwrap_or_default();
        if let Some(k) = key::decode(text, Some(pass)).await? {
            return Ok(k);
        }
    }
    Err(SshError::AuthFailed)
}

/// Try one password via `password`, or via `keyboard-interactive` if that is all the
/// server offers.
async fn try_password(h: &mut H, ctx: &mut Ctx<'_>, password: &str) -> Result<bool, SshError> {
    if ctx.offers(MethodKind::Password) {
        let r = h.authenticate_password(ctx.user.clone(), password).await.map_err(proto)?;
        ctx.note(&r);
        return Ok(r.success());
    }
    if ctx.offers(MethodKind::KeyboardInteractive) {
        return keyboard_interactive(h, ctx, Some(password), 0).await;
    }
    Ok(false)
}

/// Run one keyboard-interactive exchange. `password` answers only the server's first question,
/// and only if that is a single hidden prompt; everything else is asked from the user.
async fn keyboard_interactive(h: &mut H, ctx: &mut Ctx<'_>, mut password: Option<&str>, attempt: u8) -> Result<bool, SshError> {
    let mut resp = h.authenticate_keyboard_interactive_start(ctx.user.clone(), None::<String>).await.map_err(proto)?;
    loop {
        match resp {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { remaining_methods, .. } => {
                ctx.failures += 1;
                ctx.set_methods(remaining_methods);
                return Ok(false);
            }
            // Not cut to fewer: the server expects an answer to each.
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } if prompts.len() > MAX_PROMPTS => {
                return Err(SshError::TooManyPrompts);
            }
            KeyboardInteractiveAuthResponse::InfoRequest { name, instructions, prompts } => {
                let answers: Vec<String> = if prompts.is_empty() {
                    Vec::new()
                } else if let (Some(pw), true) = (password.take(), prompts.len() == 1 && !prompts[0].echo) {
                    vec![pw.to_string()]
                } else {
                    // Also with the stored password (attempt 0), for example for a one-time code:
                    // until this request is answered, russh does nothing else for the connection.
                    ctx.asked = attempt.max(1);
                    let req = CredentialRequest {
                        kind: CredentialKind::Interactive {
                            name,
                            instructions,
                            prompts: prompts.iter().map(|p| (p.prompt.clone(), p.echo)).collect(),
                        },
                        attempt: ctx.asked,
                        can_save: false,
                    };
                    let reply = ctx.ui.credentials(req).await.ok_or(SshError::Cancelled)?;
                    reply.values.iter().map(|v| v.to_string()).collect()
                };
                resp = h.authenticate_keyboard_interactive_respond(answers).await.map_err(proto)?;
            }
        }
    }
}

/// Ask the user up to three times, a question that went with the stored password included.
async fn prompt_rounds(h: &mut H, ctx: &mut Ctx<'_>) -> Result<(), SshError> {
    if !ctx.offers(MethodKind::Password) && !ctx.offers(MethodKind::KeyboardInteractive) {
        return Err(if ctx.methods.is_empty() { SshError::NoAuthMethods } else { SshError::AuthFailed });
    }
    for attempt in ctx.asked + 1..=MAX_ATTEMPTS {
        if ctx.offers(MethodKind::Password) {
            let req = CredentialRequest { kind: CredentialKind::Password, attempt, can_save: ctx.can_save };
            let reply = ctx.ui.credentials(req).await.ok_or(SshError::Cancelled)?;
            let pw: Zeroizing<String> = reply.values.first().cloned().unwrap_or_default();
            let r = h.authenticate_password(ctx.user.clone(), pw.as_str()).await.map_err(proto)?;
            if r.success() {
                if reply.save && ctx.can_save {
                    ctx.ui.password_to_save(pw);
                }
                return Ok(());
            }
            ctx.note(&r);
        } else if ctx.offers(MethodKind::KeyboardInteractive) {
            if keyboard_interactive(h, ctx, None, attempt).await? {
                return Ok(());
            }
        } else {
            break;
        }
    }
    Err(SshError::AuthFailed)
}

/// Try every identity of the running SSH agent (Windows OpenSSH agent, then Pageant;
/// `SSH_AUTH_SOCK` elsewhere).
async fn agent_auth(h: &mut H, ctx: &mut Ctx<'_>, legacy: bool) -> Result<bool, SshError> {
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ClientOptions;
        if let Ok(pipe) = ClientOptions::new().open(r"\\.\pipe\openssh-ssh-agent") {
            let mut agent = russh::keys::agent::client::AgentClient::connect(pipe);
            if try_agent_identities(h, ctx, &mut agent, legacy).await? {
                return Ok(true);
            }
        }
        if let Ok(mut agent) = russh::keys::agent::client::AgentClient::connect_pageant().await {
            if try_agent_identities(h, ctx, &mut agent, legacy).await? {
                return Ok(true);
            }
        }
    }
    #[cfg(unix)]
    {
        if let Ok(mut agent) = russh::keys::agent::client::AgentClient::connect_env().await {
            if try_agent_identities(h, ctx, &mut agent, legacy).await? {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

async fn try_agent_identities<S>(
    h: &mut H,
    ctx: &mut Ctx<'_>,
    agent: &mut russh::keys::agent::client::AgentClient<S>,
    legacy: bool,
) -> Result<bool, SshError>
where
    S: russh::keys::agent::client::AgentStream + Send + Unpin + 'static,
{
    let Ok(ids) = agent.request_identities().await else { return Ok(false) };
    let hash = rsa_hash(h, legacy).await;
    for id in ids {
        let key = match id {
            russh::keys::agent::AgentIdentity::PublicKey { key, .. } => key,
            _ => continue,
        };
        match h.authenticate_publickey_with(ctx.user.clone(), key, hash, agent).await {
            Ok(r) if r.success() => return Ok(true),
            Ok(r) => ctx.note(&r),
            Err(_) => continue,
        }
    }
    Ok(false)
}
