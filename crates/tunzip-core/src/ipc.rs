//! Local daemon IPC over Unix domain socket (`<data_dir>/daemon.sock`, `0600`) on Unix
//! and named pipe on Windows.
//!
//! Uses a minimal JSON-lines protocol mapping 1:1 to [`crate::contract::TunzipService`],
//! streaming [`ProgressUpdate`] frames for long-running operations and [`CoreEvent`] frames
//! for [`TunzipService::subscribe`].

use std::path::{Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use share_proto::ErrorCode;
use tokio::io::{AsyncBufReadExt as _, AsyncRead, AsyncWrite, AsyncWriteExt as _, BufReader};
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::contract::{
    CoreEvent, NameAvailability, NameRecord, NameReleaseResult, NameTransferResult, ProgressSink,
    ProgressUpdate, ShareRecord, ShareSpec, StatusSnapshot, Target, TermsInfo, TunzipError,
    TunzipService,
};
use crate::files;

/// Default IPC socket/pipe path inside `data_dir`.
pub fn default_socket_path(data_dir: &Path) -> PathBuf {
    #[cfg(unix)]
    {
        data_dir.join("daemon.sock")
    }
    #[cfg(windows)]
    {
        use sha2::{Digest as _, Sha256};
        let digest = Sha256::digest(data_dir.to_string_lossy().as_bytes());
        let short = data_encoding::HEXLOWER.encode(&digest[..8]);
        PathBuf::from(format!(r"\\.\pipe\tunzip-{short}"))
    }
}

/// Wire request mapping 1:1 to [`TunzipService`] methods.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case")]
enum IpcRequest {
    Status,
    Terms,
    AcceptTerms { edge: String, rev: String },
    ShareStart { spec: ShareSpec },
    ShareStop { target: Target },
    ShareList,
    NameCheck { name: String },
    NameReserve { name: String },
    NameList,
    NameRelease { name: String },
    NamePrimary { name: String },
    NameRotate { name: String, compromised: bool },
    NameTransfer { name: String, to_mesh: String },
    Subscribe,
}

/// Wire response frame sent from daemon to client.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "frame", rename_all = "snake_case")]
enum IpcFrame {
    Progress { update: ProgressUpdate },
    Event { event: CoreEvent },
    Ok { result: Value },
    Err { error: IpcError },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum IpcError {
    EdgeCode {
        code: ErrorCode,
        message: String,
        retry_after_s: Option<u64>,
        reclaim_after_ms: Option<u64>,
        reason: Option<String>,
    },
    Config {
        message: String,
    },
    Io {
        message: String,
    },
    Edge {
        message: String,
    },
    InvalidInput {
        message: String,
    },
    NotFound {
        message: String,
    },
    Cancelled,
    ConfirmationRequired {
        what: String,
        command: String,
    },
}

impl From<&TunzipError> for IpcError {
    fn from(e: &TunzipError) -> Self {
        match e {
            TunzipError::EdgeCode {
                code,
                message,
                retry_after_s,
                reclaim_after_ms,
                reason,
            } => IpcError::EdgeCode {
                code: *code,
                message: message.clone(),
                retry_after_s: *retry_after_s,
                reclaim_after_ms: *reclaim_after_ms,
                reason: reason.clone(),
            },
            TunzipError::Config(m) => IpcError::Config { message: m.clone() },
            TunzipError::Io(err) => IpcError::Io {
                message: err.to_string(),
            },
            TunzipError::Edge(m) => IpcError::Edge { message: m.clone() },
            TunzipError::InvalidInput(m) => IpcError::InvalidInput { message: m.clone() },
            TunzipError::NotFound(m) => IpcError::NotFound { message: m.clone() },
            TunzipError::Cancelled => IpcError::Cancelled,
            TunzipError::ConfirmationRequired { what, command } => IpcError::ConfirmationRequired {
                what: what.clone(),
                command: command.clone(),
            },
        }
    }
}

impl From<IpcError> for TunzipError {
    fn from(e: IpcError) -> Self {
        match e {
            IpcError::EdgeCode {
                code,
                message,
                retry_after_s,
                reclaim_after_ms,
                reason,
            } => TunzipError::EdgeCode {
                code,
                message,
                retry_after_s,
                reclaim_after_ms,
                reason,
            },
            IpcError::Config { message } => TunzipError::Config(message),
            IpcError::Io { message } => TunzipError::Io(std::io::Error::other(message)),
            IpcError::Edge { message } => TunzipError::Edge(message),
            IpcError::InvalidInput { message } => TunzipError::InvalidInput(message),
            IpcError::NotFound { message } => TunzipError::NotFound(message),
            IpcError::Cancelled => TunzipError::Cancelled,
            IpcError::ConfirmationRequired { what, command } => {
                TunzipError::ConfirmationRequired { what, command }
            }
        }
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, frame: &IpcFrame) -> std::io::Result<()> {
    let mut line = serde_json::to_vec(frame).map_err(std::io::Error::other)?;
    line.push(b'\n');
    w.write_all(&line).await?;
    w.flush().await
}

async fn handle_conn<S>(stream: S, service: Arc<dyn TunzipService>, shutdown: CancellationToken)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (r, mut w) = tokio::io::split(stream);
    let mut reader = BufReader::new(r);
    let mut line = String::new();
    let Ok(n) = reader.read_line(&mut line).await else {
        return;
    };
    if n == 0 {
        return;
    }
    let req: IpcRequest = match serde_json::from_str(line.trim()) {
        Ok(r) => r,
        Err(e) => {
            let _ = write_frame(
                &mut w,
                &IpcFrame::Err {
                    error: IpcError::InvalidInput {
                        message: format!("malformed IPC request: {e}"),
                    },
                },
            )
            .await;
            return;
        }
    };

    if matches!(req, IpcRequest::Subscribe) {
        let mut rx = service.subscribe();
        loop {
            tokio::select! {
                ev = rx.recv() => match ev {
                    Ok(event) => {
                        if write_frame(&mut w, &IpcFrame::Event { event }).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(_)) => continue,
                    Err(broadcast::error::RecvError::Closed) => break,
                },
                () = shutdown.cancelled() => break,
            }
        }
        return;
    }

    let (progress_sink, mut progress_rx) = ProgressSink::channel();
    let svc = service.clone();
    let fut = tokio::spawn(async move { dispatch(&*svc, req, progress_sink).await });
    tokio::pin!(fut);

    let result = loop {
        tokio::select! {
            biased;
            Some(update) = progress_rx.recv() => {
                let _ = write_frame(&mut w, &IpcFrame::Progress { update }).await;
            }
            res = &mut fut => {
                // Drain any buffered progress updates before the final frame.
                while let Ok(update) = progress_rx.try_recv() {
                    let _ = write_frame(&mut w, &IpcFrame::Progress { update }).await;
                }
                break res;
            }
        }
    };

    let frame = match result {
        Ok(Ok(val)) => IpcFrame::Ok { result: val },
        Ok(Err(err)) => IpcFrame::Err {
            error: IpcError::from(&err),
        },
        Err(join_err) => IpcFrame::Err {
            error: IpcError::Edge {
                message: format!("daemon task panicked: {join_err}"),
            },
        },
    };
    let _ = write_frame(&mut w, &frame).await;
}

async fn dispatch(
    svc: &dyn TunzipService,
    req: IpcRequest,
    progress: ProgressSink,
) -> Result<Value, TunzipError> {
    let val = match req {
        IpcRequest::Status => serde_json::to_value(svc.status().await?),
        IpcRequest::Terms => serde_json::to_value(svc.terms().await?),
        IpcRequest::AcceptTerms { edge, rev } => {
            serde_json::to_value(svc.accept_terms(&edge, &rev).await?)
        }
        IpcRequest::ShareStart { spec } => {
            serde_json::to_value(svc.share_start(spec, progress).await?)
        }
        IpcRequest::ShareStop { target } => serde_json::to_value(svc.share_stop(target).await?),
        IpcRequest::ShareList => serde_json::to_value(svc.share_list().await?),
        IpcRequest::NameCheck { name } => serde_json::to_value(svc.name_check(&name).await?),
        IpcRequest::NameReserve { name } => {
            serde_json::to_value(svc.name_reserve(&name, progress).await?)
        }
        IpcRequest::NameList => serde_json::to_value(svc.name_list().await?),
        IpcRequest::NameRelease { name } => serde_json::to_value(svc.name_release(&name).await?),
        IpcRequest::NamePrimary { name } => serde_json::to_value(svc.name_primary(&name).await?),
        IpcRequest::NameRotate { name, compromised } => {
            serde_json::to_value(svc.name_rotate(&name, compromised, progress).await?)
        }
        IpcRequest::NameTransfer { name, to_mesh } => {
            serde_json::to_value(svc.name_transfer(&name, &to_mesh).await?)
        }
        IpcRequest::Subscribe => Ok(Value::Null),
    };
    val.map_err(|e| TunzipError::Edge(format!("IPC serialize error: {e}")))
}

/// Local IPC server exposing a [`TunzipService`] to CLI and MCP clients.
pub struct DaemonServer {
    socket_path: PathBuf,
    cancel: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl DaemonServer {
    /// Start serving `service` at `socket_path` (Unix socket with `0600` perms, or Windows named pipe).
    pub async fn start(
        socket_path: PathBuf,
        service: Arc<dyn TunzipService>,
    ) -> Result<Self, TunzipError> {
        let cancel = CancellationToken::new();

        #[cfg(unix)]
        let task = {
            use std::os::unix::fs::PermissionsExt as _;
            if let Some(parent) = socket_path.parent()
                && !parent.as_os_str().is_empty()
            {
                files::private_dir(parent)?;
            }
            if socket_path.exists() {
                // Only remove stale socket if nothing is listening on it.
                if tokio::net::UnixStream::connect(&socket_path).await.is_ok() {
                    return Err(TunzipError::InvalidInput(format!(
                        "a tunzip daemon is already listening on {}",
                        socket_path.display()
                    )));
                }
                let _ = std::fs::remove_file(&socket_path);
            }
            let listener = tokio::net::UnixListener::bind(&socket_path)?;
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;

            let shutdown = cancel.clone();
            let path_for_cleanup = socket_path.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        accepted = listener.accept() => match accepted {
                            Ok((stream, _)) => {
                                let svc = service.clone();
                                let sd = shutdown.clone();
                                tokio::spawn(handle_conn(stream, svc, sd));
                            }
                            Err(e) => {
                                tracing::warn!("daemon accept error: {e}");
                            }
                        },
                        () = shutdown.cancelled() => break,
                    }
                }
                let _ = std::fs::remove_file(&path_for_cleanup);
            })
        };

        #[cfg(windows)]
        let task = {
            use tokio::net::windows::named_pipe::ServerOptions;
            let pipe_name = socket_path.to_string_lossy().into_owned();
            // Create first instance to fail fast if already bound.
            let mut server = ServerOptions::new()
                .first_pipe_instance(true)
                .create(&pipe_name)?;
            let shutdown = cancel.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        res = server.connect() => {
                            if let Err(e) = res {
                                tracing::warn!("daemon pipe connect error: {e}");
                                break;
                            }
                            let connected = server;
                            match ServerOptions::new().create(&pipe_name) {
                                Ok(next) => server = next,
                                Err(e) => {
                                    tracing::warn!("daemon pipe recreate error: {e}");
                                    let svc = service.clone();
                                    let sd = shutdown.clone();
                                    tokio::spawn(handle_conn(connected, svc, sd));
                                    break;
                                }
                            }
                            let svc = service.clone();
                            let sd = shutdown.clone();
                            tokio::spawn(handle_conn(connected, svc, sd));
                        }
                        () = shutdown.cancelled() => break,
                    }
                }
            })
        };

        Ok(Self {
            socket_path,
            cancel,
            task,
        })
    }

    /// Socket or named pipe path.
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Stop accepting new IPC connections and clean up the socket file.
    pub async fn shutdown(self) {
        self.cancel.cancel();
        let _ = self.task.await;
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }
}

/// [`TunzipService`] client backed by a running `tunzip daemon` over local IPC.
pub struct ProxyService {
    socket_path: PathBuf,
    events: broadcast::Sender<CoreEvent>,
    cancel: CancellationToken,
}

impl ProxyService {
    /// Check whether a daemon is reachable at `socket_path` and return a [`ProxyService`] client.
    pub async fn try_connect(socket_path: PathBuf) -> Option<Self> {
        #[cfg(unix)]
        {
            if !socket_path.exists() {
                return None;
            }
            if tokio::net::UnixStream::connect(&socket_path).await.is_err() {
                return None;
            }
        }
        #[cfg(windows)]
        {
            use tokio::net::windows::named_pipe::ClientOptions;
            let name = socket_path.to_string_lossy().into_owned();
            if ClientOptions::new().open(&name).is_err() {
                return None;
            }
        }
        Some(Self::new(socket_path))
    }

    /// Create a [`ProxyService`] pointing at `socket_path` and spawn its event bridge.
    pub fn new(socket_path: PathBuf) -> Self {
        let (events, _) = broadcast::channel(256);
        let cancel = CancellationToken::new();

        // Background subscription forwarder.
        let path = socket_path.clone();
        let tx = events.clone();
        let stop = cancel.clone();
        tokio::spawn(async move {
            loop {
                if stop.is_cancelled() {
                    break;
                }
                if let Ok(stream) = connect_ipc(&path).await {
                    let (r, mut w) = tokio::io::split(stream);
                    let mut req_bytes =
                        serde_json::to_vec(&IpcRequest::Subscribe).unwrap_or_default();
                    req_bytes.push(b'\n');
                    if w.write_all(&req_bytes).await.is_ok() {
                        let _ = w.flush().await;
                        let mut lines = BufReader::new(r).lines();
                        loop {
                            tokio::select! {
                                line = lines.next_line() => match line {
                                    Ok(Some(l)) => {
                                        if let Ok(IpcFrame::Event { event }) = serde_json::from_str(&l) {
                                            let _ = tx.send(event);
                                        }
                                    }
                                    _ => break,
                                },
                                () = stop.cancelled() => return,
                            }
                        }
                    }
                }
                tokio::select! {
                    () = tokio::time::sleep(std::time::Duration::from_millis(500)) => {}
                    () = stop.cancelled() => break,
                }
            }
        });

        Self {
            socket_path,
            events,
            cancel,
        }
    }

    async fn call<T: serde::de::DeserializeOwned>(
        &self,
        req: IpcRequest,
        progress: Option<&ProgressSink>,
    ) -> Result<T, TunzipError> {
        let stream = connect_ipc(&self.socket_path).await?;
        let (r, mut w) = tokio::io::split(stream);
        let mut line = serde_json::to_vec(&req)
            .map_err(|e| TunzipError::Edge(format!("IPC encode error: {e}")))?;
        line.push(b'\n');
        w.write_all(&line).await?;
        w.flush().await?;

        let mut lines = BufReader::new(r).lines();
        while let Some(raw) = lines.next_line().await? {
            let frame: IpcFrame = serde_json::from_str(&raw)
                .map_err(|e| TunzipError::Edge(format!("IPC decode error: {e}")))?;
            match frame {
                IpcFrame::Progress { update } => {
                    if let Some(sink) = progress {
                        sink.send(update);
                    }
                }
                IpcFrame::Event { .. } => {}
                IpcFrame::Ok { result } => {
                    return serde_json::from_value(result)
                        .map_err(|e| TunzipError::Edge(format!("IPC result decode: {e}")));
                }
                IpcFrame::Err { error } => return Err(error.into()),
            }
        }
        Err(TunzipError::Edge(
            "daemon closed IPC connection before responding".into(),
        ))
    }
}

impl Drop for ProxyService {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

#[cfg(unix)]
async fn connect_ipc(path: &Path) -> Result<tokio::net::UnixStream, TunzipError> {
    tokio::net::UnixStream::connect(path)
        .await
        .map_err(TunzipError::Io)
}

#[cfg(windows)]
async fn connect_ipc(
    path: &Path,
) -> Result<tokio::net::windows::named_pipe::NamedPipeClient, TunzipError> {
    use tokio::net::windows::named_pipe::ClientOptions;
    let name = path.to_string_lossy().into_owned();
    ClientOptions::new().open(&name).map_err(TunzipError::Io)
}

#[async_trait]
impl TunzipService for ProxyService {
    async fn status(&self) -> Result<StatusSnapshot, TunzipError> {
        self.call(IpcRequest::Status, None).await
    }

    async fn terms(&self) -> Result<TermsInfo, TunzipError> {
        self.call(IpcRequest::Terms, None).await
    }

    async fn accept_terms(&self, edge: &str, rev: &str) -> Result<TermsInfo, TunzipError> {
        self.call(
            IpcRequest::AcceptTerms {
                edge: edge.to_owned(),
                rev: rev.to_owned(),
            },
            None,
        )
        .await
    }

    async fn share_start(
        &self,
        spec: ShareSpec,
        progress: ProgressSink,
    ) -> Result<ShareRecord, TunzipError> {
        self.call(IpcRequest::ShareStart { spec }, Some(&progress))
            .await
    }

    async fn share_stop(&self, target: Target) -> Result<Vec<ShareRecord>, TunzipError> {
        self.call(IpcRequest::ShareStop { target }, None).await
    }

    async fn share_list(&self) -> Result<Vec<ShareRecord>, TunzipError> {
        self.call(IpcRequest::ShareList, None).await
    }

    async fn name_check(&self, name: &str) -> Result<NameAvailability, TunzipError> {
        self.call(
            IpcRequest::NameCheck {
                name: name.to_owned(),
            },
            None,
        )
        .await
    }

    async fn name_reserve(
        &self,
        name: &str,
        progress: ProgressSink,
    ) -> Result<NameRecord, TunzipError> {
        self.call(
            IpcRequest::NameReserve {
                name: name.to_owned(),
            },
            Some(&progress),
        )
        .await
    }

    async fn name_list(&self) -> Result<Vec<NameRecord>, TunzipError> {
        self.call(IpcRequest::NameList, None).await
    }

    async fn name_release(&self, name: &str) -> Result<NameReleaseResult, TunzipError> {
        self.call(
            IpcRequest::NameRelease {
                name: name.to_owned(),
            },
            None,
        )
        .await
    }

    async fn name_primary(&self, name: &str) -> Result<NameRecord, TunzipError> {
        self.call(
            IpcRequest::NamePrimary {
                name: name.to_owned(),
            },
            None,
        )
        .await
    }

    async fn name_rotate(
        &self,
        name: &str,
        compromised: bool,
        progress: ProgressSink,
    ) -> Result<NameRecord, TunzipError> {
        self.call(
            IpcRequest::NameRotate {
                name: name.to_owned(),
                compromised,
            },
            Some(&progress),
        )
        .await
    }

    async fn name_transfer(
        &self,
        name: &str,
        to_mesh: &str,
    ) -> Result<NameTransferResult, TunzipError> {
        self.call(
            IpcRequest::NameTransfer {
                name: name.to_owned(),
                to_mesh: to_mesh.to_owned(),
            },
            None,
        )
        .await
    }

    fn subscribe(&self) -> broadcast::Receiver<CoreEvent> {
        self.events.subscribe()
    }
}

#[cfg(all(test, feature = "mock"))]
mod tests {
    use super::*;
    use crate::contract::ShareTarget;
    use crate::mock::MockService;

    #[tokio::test]
    async fn ipc_roundtrip_and_progress_and_events() {
        let tmp = tempfile::tempdir().unwrap();
        let sock = tmp.path().join("daemon.sock");
        let mock = Arc::new(MockService::new());
        let server = DaemonServer::start(sock.clone(), mock).await.unwrap();

        let proxy = ProxyService::try_connect(sock.clone()).await.unwrap();
        let mut ev_rx = proxy.subscribe();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;

        let terms = proxy.terms().await.unwrap();
        assert!(!terms.accepted);
        let accepted = proxy
            .accept_terms(&terms.edge_id, &terms.terms_rev)
            .await
            .unwrap();
        assert!(accepted.accepted);

        let (sink, mut prog_rx) = ProgressSink::channel();
        let name = proxy.name_reserve("demo", sink).await.unwrap();
        assert_eq!(name.name, "demo");
        assert!(prog_rx.try_recv().is_ok());

        let (sink, _) = ProgressSink::channel();
        let share = proxy
            .share_start(
                ShareSpec {
                    target: ShareTarget::Port(3000),
                    name: Some("demo".into()),
                    sub: None,
                    path_prefix: None,
                    expires: None,
                    password: true,
                    interstitial: None,
                },
                sink,
            )
            .await
            .unwrap();
        assert!(share.password.is_some());

        let listed = proxy.share_list().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].password.is_none());

        // Event subscription received at least one broadcast event.
        let ev = tokio::time::timeout(std::time::Duration::from_secs(2), ev_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(
            ev,
            CoreEvent::CertQueued { .. }
                | CoreEvent::NameUpdated { .. }
                | CoreEvent::CertReady { .. }
                | CoreEvent::ShareUpdated { .. }
        ));

        let stopped = proxy.share_stop(Target::Id(share.id)).await.unwrap();
        assert_eq!(stopped.len(), 1);

        server.shutdown().await;
    }
}
