//! The TUI's link to the daemon over IPC (`cesa_conn_system::ipc`).
//!
//! The UI loop is synchronous and Argon2 in the daemon takes a while, so
//! requests run on one worker thread with its own small tokio runtime:
//! 1. UI -> worker: a [`Command`] over a channel (never blocks the UI)
//! 2. worker -> daemon: one IPC request per command (bounded, timed)
//! 3. worker -> UI: the outcome as a [`LinkEvent`], polled every frame
//!
//! Passwords only pass through here inside [`PasswordUpdate`] (zeroizing);
//! the worker drops the request, and with it the password, right after sending.
//! Nothing key-related is kept here: no keys, no salts (both are the daemon's).

use std::path::PathBuf;
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::thread;

use cesa_conn_system::{
    ipc::{
        self, DeviceAddress, FINGERPRINT_LEN, IpcErrors, JoinPasswords, PairingPrompt,
        PasswordUpdate, PeerInfo, Request, Response, Status,
    },
    pairing_code::PairingCode,
};

/// Which of the two keys a password is for.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum KeyKind {
    /// Password 1: authentication and discovery.
    Auth,
    /// Password 2: data transfer.
    Data,
}

/// Work for the worker thread.
pub enum Command {
    /// Ask for the daemon's status and its paired devices.
    Refresh,
    /// Send a password; the daemon derives and keeps the key.
    SetPassword {
        kind: KeyKind,
        update: PasswordUpdate,
    },
    /// Open the saved vault with the data password.
    Unlock(PasswordUpdate),
    /// Open the saved vault with both passwords (Enhanced security).
    UnlockBoth(JoinPasswords),
    /// Turn automatic login on (d_key into the OS keychain) or off.
    SetAutoLogin(bool),
    /// Turn Enhanced security on (both passwords at every start) or off.
    SetEnhanced(bool),
    /// Turn Enhanced security on with automatic login off first: both
    /// requests, in that order, and one answer for the two.
    EnhancedOn,
    /// Turn networking on or off (saved by the daemon).
    SetSync(bool),
    /// Turn clipboard sync on or off (saved by the daemon).
    SetClipboard(bool),
    /// Open the daemon's "Add device" window.
    AddDevice,
    /// "Add device", and connect to the device at this address too.
    AddDeviceAt(DeviceAddress),
    /// The user's answer to a pairing prompt.
    AnswerPairing {
        id: u32,
        code: PairingCode,
        accept: bool,
    },
    /// Join the group of a device with "Add device" open (both passwords).
    JoinGroup(JoinPasswords),
    /// Join through the device at this address (no LAN search).
    JoinGroupAt(DeviceAddress, JoinPasswords),
    /// End a running join.
    CancelJoin,
    /// End the "Add device" window early.
    StopAddDevice,
    /// Remove the paired device with this fingerprint from this device.
    ForgetPeer([u8; FINGERPRINT_LEN]),
    /// Wipe this device back to fresh (it leaves its group).
    ResetDevice,
}

/// What a refresh brings back: status, paired devices and the pairing
/// waiting for the user (asked for only when the status says one waits).
pub type Refresh = (Status, Vec<PeerInfo>, Option<PairingPrompt>);

/// What the worker reports back.
#[derive(Debug, PartialEq)]
pub enum LinkEvent {
    /// Answer to [`Command::Refresh`].
    Refreshed(Result<Refresh, IpcErrors>),
    /// Answer to [`Command::SetPassword`].
    PasswordSet {
        kind: KeyKind,
        result: Result<(), IpcErrors>,
    },
    /// Answer to [`Command::Unlock`] (`both` false) and
    /// [`Command::UnlockBoth`] (`both` true): which one it was, so a wrong
    /// password is reported for the request that was really sent.
    Unlocked {
        both: bool,
        result: Result<(), IpcErrors>,
    },
    /// Answer to [`Command::SetAutoLogin`].
    AutoLoginSet {
        on: bool,
        result: Result<(), IpcErrors>,
    },
    /// Answer to [`Command::SetEnhanced`].
    EnhancedSet {
        on: bool,
        result: Result<(), IpcErrors>,
    },
    /// Answer to [`Command::EnhancedOn`]: what each of its two requests got.
    EnhancedOnSet {
        auto_login_off: Result<(), IpcErrors>,
        enhanced: Result<(), IpcErrors>,
    },
    /// Answer to [`Command::SetSync`].
    SyncSet {
        on: bool,
        result: Result<(), IpcErrors>,
    },
    /// Answer to [`Command::SetClipboard`].
    ClipboardSet {
        on: bool,
        result: Result<(), IpcErrors>,
    },
    /// Answer to [`Command::AddDevice`].
    AddDeviceStarted(Result<(), IpcErrors>),
    /// Answer to [`Command::AnswerPairing`].
    PairingAnswered {
        accept: bool,
        result: Result<(), IpcErrors>,
    },
    /// Answer to [`Command::JoinGroup`] (the join runs on in the daemon).
    JoinStarted(Result<(), IpcErrors>),
    /// Answer to [`Command::CancelJoin`].
    JoinCancelled(Result<(), IpcErrors>),
    /// Answer to [`Command::StopAddDevice`].
    AddDeviceStopped(Result<(), IpcErrors>),
    /// Answer to [`Command::ForgetPeer`].
    PeerForgotten(Result<(), IpcErrors>),
    /// Answer to [`Command::ResetDevice`].
    DeviceReset(Result<(), IpcErrors>),
    /// The worker is gone (its runtime couldn't start, or it panicked).
    WorkerStopped,
}

/// The UI's handle on the worker. Dropping it stops the worker.
pub struct DaemonLink {
    commands: Sender<Command>,
    events: Receiver<LinkEvent>,
}

impl DaemonLink {
    /// Starts the worker, talking to the daemon at the default socket.
    pub fn spawn() -> std::io::Result<Self> {
        Self::spawn_with(None)
    }

    /// Starts the worker; `socket` overrides the default path (tests).
    fn spawn_with(socket: Option<PathBuf>) -> std::io::Result<Self> {
        let (commands, command_rx) = mpsc::channel::<Command>();
        let (event_tx, events) = mpsc::channel::<LinkEvent>();

        thread::Builder::new()
            .name("cesa-daemon-link".into())
            .spawn(move || worker(socket, &command_rx, &event_tx))?;

        Ok(Self { commands, events })
    }

    /// Queues a command. `false` if the worker is gone.
    pub fn send(&self, command: Command) -> bool {
        self.commands.send(command).is_ok()
    }

    /// The next finished event, without blocking.
    pub fn try_recv(&self) -> Option<LinkEvent> {
        match self.events.try_recv() {
            Ok(event) => Some(event),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => Some(LinkEvent::WorkerStopped),
        }
    }
}

/// The worker loop: one command at a time until the UI drops its sender.
fn worker(socket: Option<PathBuf>, commands: &Receiver<Command>, events: &Sender<LinkEvent>) {
    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()
    else {
        // dropping `events` also tells the UI, this just says it first
        let _ = events.send(LinkEvent::WorkerStopped);
        return;
    };

    while let Ok(command) = commands.recv() {
        let event = runtime.block_on(run_command(socket.as_ref(), command));

        if events.send(event).is_err() {
            return;
        }
    }
}

/// Runs one command against the daemon.
async fn run_command(socket: Option<&PathBuf>, command: Command) -> LinkEvent {
    match command {
        Command::Refresh => LinkEvent::Refreshed(refresh(socket).await),
        Command::SetPassword { kind, update } => {
            let request = match kind {
                KeyKind::Auth => Request::SetAuthPassword(update),
                KeyKind::Data => Request::SetDataPassword(update),
            };

            LinkEvent::PasswordSet {
                kind,
                result: send_done(socket, request).await,
            }
        }
        Command::Unlock(update) => LinkEvent::Unlocked {
            both: false,
            result: send_done(socket, Request::Unlock(update)).await,
        },
        // both passwords move into the request, wiped when it is dropped
        Command::UnlockBoth(passwords) => LinkEvent::Unlocked {
            both: true,
            result: send_done(socket, Request::UnlockBoth(passwords)).await,
        },
        Command::SetEnhanced(on) => LinkEvent::EnhancedSet {
            on,
            result: send_done(socket, Request::SetEnhanced(on)).await,
        },
        // one command for both, so no other request's answer (a manual
        // "automatic login off" sent just before) is taken for these
        Command::EnhancedOn => {
            let auto_login_off = send_done(socket, Request::SetAutoLogin(false)).await;
            // sent whatever that got: the daemon refuses it while automatic
            // login is still on, and the key is never put back from here
            let enhanced = send_done(socket, Request::SetEnhanced(true)).await;
            LinkEvent::EnhancedOnSet {
                auto_login_off,
                enhanced,
            }
        }
        Command::SetAutoLogin(on) => LinkEvent::AutoLoginSet {
            on,
            result: send_done(socket, Request::SetAutoLogin(on)).await,
        },
        Command::SetSync(on) => LinkEvent::SyncSet {
            on,
            result: send_done(socket, Request::SetSync(on)).await,
        },
        Command::SetClipboard(on) => LinkEvent::ClipboardSet {
            on,
            result: send_done(socket, Request::SetClipboard(on)).await,
        },
        Command::AddDevice => {
            LinkEvent::AddDeviceStarted(send_done(socket, Request::AddDevice).await)
        }
        Command::AddDeviceAt(at) => {
            LinkEvent::AddDeviceStarted(send_done(socket, Request::AddDeviceAt(at)).await)
        }
        Command::AnswerPairing { id, code, accept } => LinkEvent::PairingAnswered {
            accept,
            result: send_done(socket, Request::AnswerPairing { id, code, accept }).await,
        },
        // the passwords move into the request, wiped when it is dropped
        Command::JoinGroup(passwords) => {
            LinkEvent::JoinStarted(send_done(socket, Request::JoinGroup(passwords)).await)
        }
        Command::JoinGroupAt(at, passwords) => {
            LinkEvent::JoinStarted(send_done(socket, Request::JoinGroupAt(at, passwords)).await)
        }
        Command::CancelJoin => {
            LinkEvent::JoinCancelled(send_done(socket, Request::CancelJoin).await)
        }
        Command::StopAddDevice => {
            LinkEvent::AddDeviceStopped(send_done(socket, Request::StopAddDevice).await)
        }
        Command::ForgetPeer(fingerprint) => {
            LinkEvent::PeerForgotten(send_done(socket, Request::ForgetPeer(fingerprint)).await)
        }
        Command::ResetDevice => {
            LinkEvent::DeviceReset(send_done(socket, Request::ResetDevice).await)
        }
    }
}

/// Sends a request answered with `Done`. Takes the request by value so a
/// password in it is wiped right after sending, not later.
async fn send_done(socket: Option<&PathBuf>, request: Request) -> Result<(), IpcErrors> {
    let result = match send(socket, &request).await {
        Ok(Response::Done) => Ok(()),
        Ok(_) => Err(IpcErrors::Malformed),
        Err(e) => Err(e),
    };

    drop(request);

    result
}

/// Status first, then the paired devices, then the waiting pairing (if
/// the status says there is one).
async fn refresh(socket: Option<&PathBuf>) -> Result<Refresh, IpcErrors> {
    let Response::Status(status) = send(socket, &Request::Status).await? else {
        return Err(IpcErrors::Malformed);
    };

    let Response::Peers(peers) = send(socket, &Request::ListPeers).await? else {
        return Err(IpcErrors::Malformed);
    };

    let pairing = if status.pending_pairings > 0 {
        let Response::Pairing(pairing) = send(socket, &Request::PendingPairing).await? else {
            return Err(IpcErrors::Malformed);
        };
        pairing
    } else {
        None
    };

    Ok((status, peers, pairing))
}

async fn send(socket: Option<&PathBuf>, request: &Request) -> Result<Response, IpcErrors> {
    match socket {
        #[cfg(unix)]
        Some(path) => ipc::request_at(path, request).await,
        #[cfg(not(unix))]
        Some(_) => Err(IpcErrors::Unsupported),
        None => ipc::request(request).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cesa_conn_system::ipc::DaemonError;
    use zeroize::Zeroizing;

    /// Test that a missing daemon is reported, not hung on
    #[cfg(unix)]
    #[test]
    fn test_no_daemon_reports_error() {
        let dir = std::env::temp_dir().join(format!("cesa-tui-nodaemon-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = ipc::prepare_socket_dir(&dir).unwrap();

        let link = DaemonLink::spawn_with(Some(path.clone())).unwrap();
        assert!(link.send(Command::Refresh));

        let event = wait_for_event(&link);
        assert_eq!(event, LinkEvent::Refreshed(Err(IpcErrors::FailedToConnect)));

        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Test the link end to end against a fake daemon on a real socket:
    /// refresh returns status + peers, and a password arrives intact
    #[cfg(unix)]
    #[test]
    fn test_link_against_fake_daemon() {
        use tokio::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("cesa-tui-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = ipc::prepare_socket_dir(&dir).unwrap();

        let status = Status {
            auth_key_set: true,
            data_key_set: false,
            network_running: true,
            trusted_peers: 1,
            pending_pairings: 1,
            ..Status::default()
        };
        let peer = PeerInfo {
            fingerprint: [0xab; ipc::FINGERPRINT_LEN],
            name: "laptop".into(),
            state: ipc::PeerState::Ok,
        };
        let prompt = PairingPrompt {
            id: 9,
            name: "10.0.0.2:50000".into(),
            code: [1, 2, 3, 4, 5, 6, 7, 8],
        };

        // fake daemon: answers every request, hands the changes back to the test
        let (seen_tx, seen_rx) = mpsc::channel::<Vec<u8>>();
        let server_path = path.clone();
        let answer_peer = peer.clone();
        let answer_prompt = prompt.clone();
        let server = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();

            rt.block_on(async move {
                let listener = UnixListener::bind(&server_path).unwrap();

                for _ in 0..21 {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let body = ipc::read_frame(&mut stream).await.unwrap();

                    let answer = match Request::decode(&body).unwrap() {
                        Request::Status => Response::Status(status).encode(),
                        Request::ListPeers => Response::Peers(vec![answer_peer.clone()]).encode(),
                        Request::PendingPairing => {
                            Response::Pairing(Some(answer_prompt.clone())).encode()
                        }
                        Request::SetAuthPassword(_)
                        | Request::SetDataPassword(_)
                        | Request::Unlock(_)
                        | Request::SetAutoLogin(_)
                        | Request::SetSync(_)
                        | Request::SetClipboard(_)
                        | Request::AddDevice
                        | Request::AnswerPairing { .. }
                        | Request::JoinGroup(_)
                        | Request::CancelJoin
                        | Request::StopAddDevice
                        | Request::ForgetPeer(_)
                        | Request::ResetDevice
                        | Request::AddDeviceAt(_)
                        | Request::JoinGroupAt(..)
                        | Request::UnlockBoth(_)
                        | Request::SetEnhanced(_) => {
                            seen_tx.send(body.to_vec()).unwrap();
                            Response::Done.encode()
                        }
                    };

                    ipc::write_frame(&mut stream, &answer).await.unwrap();
                }
            });
        });

        // the listener must exist before the first connect
        // bounded, so a failed server thread can't hang the test
        for _ in 0..2000 {
            if path.exists() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(path.exists(), "fake daemon didn't start");

        let link = DaemonLink::spawn_with(Some(path)).unwrap();

        // the status says a pairing waits, so the refresh brings it along
        assert!(link.send(Command::Refresh));
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::Refreshed(Ok((status, vec![peer], Some(prompt))))
        );

        assert!(link.send(Command::SetPassword {
            kind: KeyKind::Data,
            update: PasswordUpdate {
                password: Zeroizing::new(b"hunter2".to_vec()),
            },
        }));
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::PasswordSet {
                kind: KeyKind::Data,
                result: Ok(()),
            }
        );

        let Request::SetDataPassword(sent) = Request::decode(&seen_rx.recv().unwrap()).unwrap()
        else {
            panic!("expected a data password request");
        };
        assert_eq!(sent.password.as_slice(), b"hunter2");

        // unlock and automatic login reach the daemon as such
        assert!(link.send(Command::Unlock(PasswordUpdate {
            password: Zeroizing::new(b"data password!".to_vec()),
        })));
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::Unlocked {
                both: false,
                result: Ok(())
            }
        );
        let Request::Unlock(sent) = Request::decode(&seen_rx.recv().unwrap()).unwrap() else {
            panic!("expected an unlock request");
        };
        assert_eq!(sent.password.as_slice(), b"data password!");

        // Enhanced security: both passwords arrive intact, the switch as such
        assert!(link.send(Command::UnlockBoth(JoinPasswords {
            auth: PasswordUpdate {
                password: Zeroizing::new(b" auth pw".to_vec()),
            },
            data: PasswordUpdate {
                password: Zeroizing::new(b"data pw ".to_vec()),
            },
        })));
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::Unlocked {
                both: true,
                result: Ok(())
            }
        );
        let Some(Request::UnlockBoth(sent)) = Request::decode(&seen_rx.recv().unwrap()) else {
            panic!("not an UnlockBoth");
        };
        assert_eq!(sent.auth.password.as_slice(), b" auth pw");
        assert_eq!(sent.data.password.as_slice(), b"data pw ");
        assert!(link.send(Command::SetEnhanced(true)));
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::EnhancedSet {
                on: true,
                result: Ok(())
            }
        );
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()),
            Some(Request::SetEnhanced(true))
        ));

        // Enhanced on: automatic login off first, then Enhanced, one answer
        assert!(link.send(Command::EnhancedOn));
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::EnhancedOnSet {
                auto_login_off: Ok(()),
                enhanced: Ok(())
            }
        );
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()),
            Some(Request::SetAutoLogin(false))
        ));
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()),
            Some(Request::SetEnhanced(true))
        ));

        assert!(link.send(Command::SetAutoLogin(true)));
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::AutoLoginSet {
                on: true,
                result: Ok(())
            }
        );
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()).unwrap(),
            Request::SetAutoLogin(true)
        ));

        // sync, add device and the pairing answer reach the daemon as such
        assert!(link.send(Command::SetSync(true)));
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::SyncSet {
                on: true,
                result: Ok(())
            }
        );
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()).unwrap(),
            Request::SetSync(true)
        ));

        assert!(link.send(Command::SetClipboard(true)));
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::ClipboardSet {
                on: true,
                result: Ok(())
            }
        );
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()).unwrap(),
            Request::SetClipboard(true)
        ));

        assert!(link.send(Command::AddDevice));
        assert_eq!(wait_for_event(&link), LinkEvent::AddDeviceStarted(Ok(())));
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()).unwrap(),
            Request::AddDevice
        ));

        assert!(link.send(Command::AnswerPairing {
            id: 9,
            code: [1, 2, 3, 4, 5, 6, 7, 8],
            accept: true
        }));
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::PairingAnswered {
                accept: true,
                result: Ok(())
            }
        );
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()).unwrap(),
            Request::AnswerPairing {
                id: 9,
                code: [1, 2, 3, 4, 5, 6, 7, 8],
                accept: true
            }
        ));

        // both passwords reach the daemon exactly as given
        assert!(link.send(Command::JoinGroup(JoinPasswords {
            auth: PasswordUpdate {
                password: Zeroizing::new(b"group auth".to_vec()),
            },
            data: PasswordUpdate {
                password: Zeroizing::new(b" group data ".to_vec()),
            },
        })));
        assert_eq!(wait_for_event(&link), LinkEvent::JoinStarted(Ok(())));
        let Some(Request::JoinGroup(sent)) = Request::decode(&seen_rx.recv().unwrap()) else {
            panic!("not a JoinGroup");
        };
        assert_eq!(sent.auth.password.as_slice(), b"group auth");
        assert_eq!(sent.data.password.as_slice(), b" group data ");

        // a typed address goes along unchanged
        let at = DeviceAddress::parse("10.211.55.2").unwrap();
        assert!(link.send(Command::AddDeviceAt(at)));
        assert_eq!(wait_for_event(&link), LinkEvent::AddDeviceStarted(Ok(())));
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()).unwrap(),
            Request::AddDeviceAt(sent) if sent == at
        ));
        assert!(link.send(Command::JoinGroupAt(
            at,
            JoinPasswords {
                auth: PasswordUpdate {
                    password: Zeroizing::new(b"group auth".to_vec()),
                },
                data: PasswordUpdate {
                    password: Zeroizing::new(b"group data".to_vec()),
                },
            }
        )));
        assert_eq!(wait_for_event(&link), LinkEvent::JoinStarted(Ok(())));
        let Some(Request::JoinGroupAt(sent_at, sent)) = Request::decode(&seen_rx.recv().unwrap())
        else {
            panic!("not a JoinGroupAt");
        };
        assert_eq!(sent_at, at);
        assert_eq!(sent.auth.password.as_slice(), b"group auth");
        assert_eq!(sent.data.password.as_slice(), b"group data");

        assert!(link.send(Command::CancelJoin));
        assert_eq!(wait_for_event(&link), LinkEvent::JoinCancelled(Ok(())));
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()).unwrap(),
            Request::CancelJoin
        ));

        assert!(link.send(Command::StopAddDevice));
        assert_eq!(wait_for_event(&link), LinkEvent::AddDeviceStopped(Ok(())));
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()).unwrap(),
            Request::StopAddDevice
        ));

        // forget carries the fingerprint, reset the confirm bytes
        assert!(link.send(Command::ForgetPeer([9; FINGERPRINT_LEN])));
        assert_eq!(wait_for_event(&link), LinkEvent::PeerForgotten(Ok(())));
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()),
            Some(Request::ForgetPeer([9, 9, 9, 9, 9, 9, 9, 9]))
        ));
        assert!(link.send(Command::ResetDevice));
        assert_eq!(wait_for_event(&link), LinkEvent::DeviceReset(Ok(())));
        assert!(matches!(
            Request::decode(&seen_rx.recv().unwrap()),
            Some(Request::ResetDevice)
        ));

        server.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Test that Enhanced on is one command: automatic login off, then
    /// Enhanced, in that order, each answer in its own field; a manual
    /// "automatic login off" sent just before gets its own answer and
    /// none of the command's
    #[cfg(unix)]
    #[test]
    fn test_enhanced_on_is_one_command() {
        use tokio::net::UnixListener;

        let dir = std::env::temp_dir().join(format!("cesa-tui-enh-on-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = ipc::prepare_socket_dir(&dir).unwrap();

        // the manual off is refused, the command's off goes through, then
        // Enhanced can't be saved
        let answers = [
            Response::encode_error(DaemonError::Internal),
            Response::Done.encode(),
            Response::encode_error(DaemonError::StorageFailed),
        ];
        let (seen_tx, seen_rx) = mpsc::channel::<Vec<u8>>();
        let server_path = path.clone();
        let server = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let listener = UnixListener::bind(&server_path).unwrap();
                for answer in answers {
                    let (mut stream, _) = listener.accept().await.unwrap();
                    let body = ipc::read_frame(&mut stream).await.unwrap();
                    seen_tx.send(body.to_vec()).unwrap();
                    ipc::write_frame(&mut stream, &answer).await.unwrap();
                }
            });
        });
        for _ in 0..2000 {
            if path.exists() {
                break;
            }
            thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(path.exists(), "fake daemon didn't start");

        let link = DaemonLink::spawn_with(Some(path)).unwrap();
        assert!(link.send(Command::SetAutoLogin(false)));
        assert!(link.send(Command::EnhancedOn));
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::AutoLoginSet {
                on: false,
                result: Err(IpcErrors::Daemon(DaemonError::Internal)),
            }
        );
        assert_eq!(
            wait_for_event(&link),
            LinkEvent::EnhancedOnSet {
                auto_login_off: Ok(()),
                enhanced: Err(IpcErrors::Daemon(DaemonError::StorageFailed)),
            }
        );

        let sent: Vec<_> = (0..3)
            .map(|_| Request::decode(&seen_rx.recv().unwrap()).unwrap())
            .collect();
        assert!(matches!(
            sent.as_slice(),
            [
                Request::SetAutoLogin(false),
                Request::SetAutoLogin(false),
                Request::SetEnhanced(true)
            ]
        ));
        // never "automatic login on" to put the key back
        assert!(
            !sent
                .iter()
                .any(|r| matches!(r, Request::SetAutoLogin(true)))
        );

        server.join().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
    }

    fn wait_for_event(link: &DaemonLink) -> LinkEvent {
        for _ in 0..1000 {
            if let Some(event) = link.try_recv() {
                return event;
            }
            thread::sleep(std::time::Duration::from_millis(10));
        }
        panic!("no event from the link worker within 10 s");
    }
}
