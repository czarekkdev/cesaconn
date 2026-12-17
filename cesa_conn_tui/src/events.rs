//! The daemon link's answers: how each one changes the app and the log.

use super::*;

/// Applies what the daemon link reported.
pub(super) fn handle_link_event(app: &mut App, event: LinkEvent) {
    match event {
        LinkEvent::Refreshed(Ok((status, peers, pairing))) => {
            app.refresh_in_flight = false;

            if !matches!(app.daemon, DaemonState::Up(_)) {
                app.push_log("[ INFO] Connected to the daemon");
            }

            let was_locked = matches!(&app.daemon, DaemonState::Up(s) if s.locked);
            let was_joining = matches!(&app.daemon, DaemonState::Up(s) if s.joining);
            let had_other_group = matches!(&app.daemon, DaemonState::Up(s) if s.other_group_nearby);
            if status.other_group_nearby && !had_other_group {
                app.push_log(OTHER_GROUP_HINT);
            }
            if was_joining && !status.joining {
                app.push_log(if status.saved {
                    "[ INFO] Joined the group: keys saved, sync on"
                } else {
                    "[ WARN] The join ended without joining (cancelled, timed out, or the passwords didn't match)"
                });
            }
            if status.locked && !was_locked {
                app.push_log(if status.vault_outdated {
                    "[ERROR] The saved keys are from an older CesaConn version and can't be opened: reset this device (Settings > Reset this device), then join your group again"
                } else if status.enhanced {
                    "[ WARN] Saved keys are locked: enter both passwords (Enhanced security; Esc: later, Settings > Data key)"
                } else {
                    "[ WARN] Saved keys are locked: enter the data password (Esc: later, Settings > Data key)"
                });
            }

            set_key_flags(app, status.auth_key_set, status.data_key_set);
            if status.locked {
                let kind = if status.vault_outdated {
                    SettingKind::Outdated
                } else {
                    SettingKind::Locked
                };
                for label in [AUTH_KEY_LABEL, DATA_KEY_LABEL] {
                    if let Some(s) = app.setting_mut(label) {
                        s.kind = kind.clone();
                    }
                }
            }
            if let Some(s) = app.setting_mut(AUTO_LOGIN_LABEL) {
                s.kind = if status.keychain_unavailable {
                    SettingKind::Unavailable
                } else if status.enhanced && !status.auto_login {
                    SettingKind::ExcludedByEnhanced
                } else {
                    // on (even with Enhanced, a leftover the daemon couldn't
                    // remove): shown as it is, so it can be turned off
                    SettingKind::Bool(status.auto_login)
                };
            }
            if let Some(s) = app.setting_mut(ENHANCED_LABEL) {
                s.kind = SettingKind::Recommended(status.enhanced);
            }
            if let Some(s) = app.setting_mut(SYNC_LABEL) {
                s.kind = SettingKind::Bool(status.sync_enabled);
            }
            if let Some(s) = app.setting_mut(CLIPBOARD_LABEL) {
                s.kind = if status.clipboard_unavailable {
                    SettingKind::Unavailable
                } else {
                    SettingKind::Bool(status.clipboard_enabled)
                };
            }
            log_peer_changes(app, &peers);
            app.peers = peers;
            app.clamp_peer_selection();
            show_pairing(app, pairing);
            if status.auto_login {
                app.auto_login_on_sent = false;
            }
            // a fresh device (a reset, also one that answered incomplete):
            // whatever an Enhanced attempt left was about a vault that is gone
            let fresh =
                !status.saved && !status.locked && !status.auth_key_set && !status.data_key_set;
            if fresh {
                app.enhanced_unsettled = false;
                app.enhanced_notice = None;
                app.auto_login_on_sent = false;
            }
            let was_outdated =
                matches!(&app.daemon, DaemonState::Up(s) if s.locked && s.vault_outdated);
            if was_outdated && status.locked && !status.vault_outdated {
                app.unlock_asked = false;
                app.push_log(
                    "[ INFO] The saved keys can be opened again (a backup restored?): unlock them",
                );
            }
            cancel_outdated_reset(app, &status);
            close_stale_key_editor(app, &status);
            ask_unlock(app, &status);
            settle_enhanced_on(app, &status);
            if let Some(notice) = app.enhanced_notice
                && notice.on == status.enhanced
            {
                // it changed after all (a late answer): nothing to report
                app.enhanced_notice = None;
                if app.active_popup == ActivePopup::ConfirmEnhanced(notice.on) {
                    app.active_popup = ActivePopup::None;
                }
            }
            show_enhanced_notice(app);
            app.daemon = DaemonState::Up(status);
        }
        LinkEvent::Refreshed(Err(e)) => {
            app.refresh_in_flight = false;

            // once per change, not every refresh
            if app.daemon != DaemonState::Down(e) {
                app.push_log(format!("[ WARN] Daemon not reachable: {e}"));
            }

            // nothing is known about keys or peers without the daemon; a
            // daemon that comes back locked is a new locked spell: ask again
            app.unlock_asked = false;
            set_key_flags(app, false, false);
            app.peers.clear();
            app.clamp_peer_selection();
            app.daemon = DaemonState::Down(e);
            show_pairing(app, None);
        }
        LinkEvent::PasswordSet { kind, result } => {
            let name = match kind {
                KeyKind::Auth => "auth",
                KeyKind::Data => "data",
            };

            let paired = matches!(&app.daemon, DaemonState::Up(s) if s.trusted_peers > 0);
            match result {
                Ok(()) => {
                    app.push_log(format!("[ INFO] The daemon set the {name} key"));
                    if paired {
                        // no group-wide change yet: the others keep the old one
                        app.push_log(format!(
                            "[ WARN] Your paired devices still use the old {name} password: \
                             set the same new one on each of them. Until then they show \
                             \"incorrect password\" on Devices"
                        ));
                    }
                }
                Err(e) => app.push_log(format!("[ERROR] Setting the {name} password failed: {e}")),
            }

            app.request_refresh();
        }
        LinkEvent::Unlocked { both, result } => {
            // by the request sent, not by the last status (a failed refresh
            // in between says nothing about the mode)
            app.unlock_error = match &result {
                Err(IpcErrors::Daemon(DaemonError::WrongPassword)) if both => {
                    Some("Wrong password (auth or data).")
                }
                Err(IpcErrors::Daemon(DaemonError::WrongPassword)) => Some("Wrong data password."),
                Err(IpcErrors::Daemon(DaemonError::NeedsBothPasswords)) => {
                    Some("Enhanced security is on: both passwords.")
                }
                _ => None,
            };
            match result {
                Ok(()) => app.push_log("[ INFO] Saved keys unlocked"),
                Err(IpcErrors::Daemon(DaemonError::WrongPassword)) => {
                    app.push_log(if both {
                        "[ERROR] Wrong password: the auth or the data password is wrong (which one isn't shown)"
                    } else {
                        "[ERROR] Wrong data password"
                    });
                    // ask again (the next refresh, unless a wait starts)
                    app.unlock_asked = false;
                }
                Err(IpcErrors::Daemon(DaemonError::NeedsBothPasswords)) => {
                    // Enhanced security was turned on elsewhere: ask for both
                    app.push_log("[ WARN] Enhanced security is on: enter both passwords");
                    app.unlock_asked = false;
                }
                Err(IpcErrors::Daemon(DaemonError::VaultOutdated)) => app.push_log(
                    "[ERROR] The saved keys are from an older version: reset this device, then join again",
                ),
                Err(IpcErrors::Daemon(DaemonError::UnlockDelayed)) => app.push_log(
                    "[ WARN] Too many wrong passwords: wait (see the status bar), then try again",
                ),
                Err(e) => app.push_log(format!("[ERROR] Unlocking failed: {e}")),
            }
            app.request_refresh();
        }
        LinkEvent::AutoLoginSet { on, result } => {
            log_auto_login(app, on, &result);
            // refused, or turned off since: nothing on its way any more (a
            // success is waited for in the status)
            if !on || result.is_err() {
                app.auto_login_on_sent = false;
            }
            app.request_refresh();
        }
        LinkEvent::EnhancedSet { on, result } => {
            log_enhanced(app, on, &result);
            match (on, &result) {
                (_, Ok(())) => {}
                (true, Err(e)) => report_enhanced_on_refused(app, false, e),
                (false, Err(e)) => report_enhanced_off_refused(app, e),
            }
            app.request_refresh();
        }
        LinkEvent::EnhancedOnSet {
            auto_login_off,
            enhanced,
        } => {
            log_auto_login(app, false, &auto_login_off);
            log_enhanced(app, true, &enhanced);
            match (&auto_login_off, &enhanced) {
                (_, Ok(())) => {}
                (Ok(()), Err(e)) => report_half_enhanced(app, e),
                (Err(off), Err(e)) => {
                    let off_lost = answer_lost(off);
                    // a lost answer: the key may be gone or not, the next
                    // status tells (never put back from here)
                    app.enhanced_unsettled = off_lost;
                    report_enhanced_on_refused(app, off_lost, e);
                }
            }
            app.request_refresh();
        }
        LinkEvent::SyncSet { on, result } => {
            match (on, result) {
                (true, Ok(())) => app.push_log(
                    "[ INFO] Sync on: listening for paired devices (n on Devices adds one)",
                ),
                (false, Ok(())) => app.push_log("[ INFO] Sync off: networking stopped"),
                (_, Err(IpcErrors::Daemon(DaemonError::NotSaved))) => {
                    app.push_log("[ WARN] Sync needs saved keys: set both passwords first")
                }
                (_, Err(e)) => app.push_log(format!("[ERROR] Changing sync failed: {e}")),
            }
            app.request_refresh();
        }
        LinkEvent::ClipboardSet { on, result } => {
            match (on, result) {
                (true, Ok(())) => app.push_log(
                    "[ INFO] Clipboard sync on: copied text goes to your paired devices (while Sync is on)",
                ),
                (false, Ok(())) => app.push_log("[ INFO] Clipboard sync off"),
                (_, Err(IpcErrors::Daemon(DaemonError::NotSaved))) => {
                    app.push_log("[ WARN] Clipboard sync needs saved keys: set both passwords first")
                }
                (_, Err(IpcErrors::Daemon(DaemonError::ClipboardUnavailable))) => {
                    app.push_log("[ WARN] Clipboard sync isn't supported on this platform yet")
                }
                (_, Err(e)) => app.push_log(format!("[ERROR] Changing clipboard sync failed: {e}")),
            }
            app.request_refresh();
        }
        LinkEvent::AddDeviceStarted(result) => {
            if let Err(e) = result {
                app.push_log(format!("[ERROR] Add device failed: {e}"));
            }
            app.request_refresh();
        }
        LinkEvent::PairingAnswered { accept, result } => {
            match (accept, result) {
                (true, Ok(())) => app
                    .push_log("[ INFO] Pairing accepted: paired once the other device accepts too"),
                (false, Ok(())) => app.push_log("[ INFO] Pairing rejected"),
                (_, Err(IpcErrors::Daemon(DaemonError::PairingExpired))) => {
                    app.push_log("[ WARN] Too late: that pairing request expired")
                }
                (_, Err(e)) => app.push_log(format!("[ERROR] Answering the pairing failed: {e}")),
            }
            app.request_refresh();
        }
        LinkEvent::JoinStarted(result) => {
            match result {
                Ok(()) => {}
                Err(IpcErrors::Daemon(DaemonError::AlreadyInGroup)) => app.push_log(
                    "[ WARN] This device has keys already: only a fresh device joins a group",
                ),
                Err(IpcErrors::Daemon(DaemonError::NotSaved)) => app.push_log(
                    "[ WARN] Joining needs saved keys, and this device can't save them (see the daemon log)",
                ),
                Err(e) => app.push_log(format!("[ERROR] Joining failed: {e}")),
            }
            app.request_refresh();
        }
        LinkEvent::AddDeviceStopped(result) => {
            if let Err(e) = result {
                app.push_log(format!("[ERROR] Stopping Add device failed: {e}"));
            }
            app.request_refresh();
        }
        LinkEvent::JoinCancelled(result) => {
            if let Err(e) = result {
                app.push_log(format!("[ERROR] Cancelling the join failed: {e}"));
            }
            app.request_refresh();
        }
        LinkEvent::PeerForgotten(result) => {
            match result {
                Ok(()) => app.push_log(
                    "[ INFO] Device forgotten here. It still knows the group passwords: to keep it out for good, change them on every device",
                ),
                Err(IpcErrors::Daemon(DaemonError::Locked)) => {
                    app.push_log("[ WARN] Saved keys are locked: unlock first")
                }
                Err(IpcErrors::Daemon(DaemonError::UnknownPeer)) => {
                    app.push_log("[ WARN] That device isn't paired any more")
                }
                Err(e) => app.push_log(format!("[ERROR] Forgetting the device failed: {e}")),
            }
            app.request_refresh();
        }
        LinkEvent::DeviceReset(result) => {
            match result {
                Ok(()) => {
                    app.push_log(
                        "[ INFO] Device reset: no keys, no paired devices. n on Devices joins a group",
                    );
                    // whatever an Enhanced attempt left is about a vault
                    // that is gone now
                    app.enhanced_unsettled = false;
                    app.enhanced_notice = None;
                    app.auto_login_on_sent = false;
                }
                Err(e) => app.push_log(format!(
                    "[ERROR] Reset incomplete: {e}. Run it again (see the daemon log)"
                )),
            }
            app.request_refresh();
        }
        LinkEvent::WorkerStopped => {
            if app.daemon != DaemonState::NoLink {
                app.push_log("[ERROR] The daemon link stopped, restart the UI");
            }

            set_key_flags(app, false, false);
            app.peers.clear();
            app.clamp_peer_selection();
            app.daemon = DaemonState::NoLink;
            show_pairing(app, None);
        }
    }
}

/// Logs the answer to an automatic-login change.
fn log_auto_login(app: &mut App, on: bool, result: &Result<(), IpcErrors>) {
    match (on, result) {
        (true, Ok(())) => {
            app.push_log("[ WARN] Automatic login on: the data key is in the OS keychain")
        }
        (false, Ok(())) => {
            app.push_log("[ INFO] Automatic login off: data key removed from the keychain")
        }
        (_, Err(IpcErrors::Daemon(DaemonError::AutoLoginConflict))) => app.push_log(
            "[ WARN] Automatic login can't be on with Enhanced security: turn Enhanced security off first",
        ),
        (false, Err(e)) if answer_lost(e) => app.push_log(format!(
            "[ WARN] Turning automatic login off: no answer ({e}), whether the key was removed isn't known yet"
        )),
        (_, Err(e)) => app.push_log(format!("[ERROR] Changing automatic login failed: {e}")),
    }
}

/// Logs the answer to an Enhanced security change.
fn log_enhanced(app: &mut App, on: bool, result: &Result<(), IpcErrors>) {
    match (on, result) {
        (true, Ok(())) => app.push_log(
            "[ INFO] Enhanced security on: both passwords at every start, the auth key is no longer stored",
        ),
        (false, Ok(())) => {
            app.push_log("[ WARN] Enhanced security off: the data password alone unlocks again")
        }
        (_, Err(IpcErrors::Daemon(DaemonError::NotSaved))) => {
            app.push_log("[ WARN] Enhanced security needs saved keys: set both passwords first")
        }
        (_, Err(IpcErrors::Daemon(DaemonError::Locked))) => {
            app.push_log("[ WARN] Saved keys are locked: unlock first")
        }
        (_, Err(IpcErrors::Daemon(DaemonError::AutoLoginConflict))) => app.push_log(
            "[ WARN] Turn automatic login off first: it can't be on with Enhanced security",
        ),
        (false, Err(IpcErrors::Daemon(DaemonError::StorageFailed))) => app.push_log(
            "[ERROR] Enhanced security stays on: the old automatic-login key couldn't be removed from the keychain, or the vault couldn't be saved (see the daemon log)",
        ),
        (_, Err(e)) => app.push_log(format!("[ERROR] Changing Enhanced security failed: {e}")),
    }
}

/// The request may have reached the daemon but its answer didn't come
/// back, so it may have been carried out. The other errors are a daemon
/// answer, or a request that was never sent.
pub(super) fn answer_lost(e: &IpcErrors) -> bool {
    !matches!(
        e,
        IpcErrors::Daemon(_)
            | IpcErrors::FailedToConnect
            | IpcErrors::UntrustedDaemon
            | IpcErrors::Unsupported
            | IpcErrors::NoRuntimeDir
            | IpcErrors::InsecureDirectory
            | IpcErrors::FailedToPrepareSocket
    )
}

/// Automatic login went off, then the daemon refused Enhanced security.
pub(super) const HALF_DONE_NOTICE: &[&str] = &[
    "  Automatic login is off now, but Enhanced",
    "  security stayed off (see the log). y: try again.",
];

/// Both answers of "Enhanced on" were lost and a status shows both
/// switches off: said as the current settings, not as a failure (the
/// change may still be running).
pub(super) const NOW_OFF_NOTICE: &[&str] = &[
    "  No answer: right now automatic login and",
    "  Enhanced security both show off. y: try again.",
];

/// Automatic login went off, then Enhanced security's answer was lost.
pub(super) const UNKNOWN_DONE_NOTICE: &[&str] = &[
    "  Automatic login is off now. Whether Enhanced",
    "  security came on isn't known yet: see Settings.",
];

/// The daemon couldn't turn Enhanced security off: the keychain kept the
/// old automatic-login key, or the vault couldn't be saved.
pub(super) const OFF_STORAGE_NOTICE: &[&str] = &[
    "  Not turned off: the old automatic-login key",
    "  couldn't be removed from the keychain, or the",
    "  vault couldn't be saved. Enhanced security",
    "  stays on (see the log).",
];

/// The daemon refused to turn Enhanced security off (another reason).
pub(super) const OFF_REFUSED_NOTICE: &[&str] = &[
    "  The daemon refused it: Enhanced security stays",
    "  on (see the log).",
];

/// The daemon refused Enhanced security because automatic login stayed
/// on (its removal from the keychain failed).
pub(super) const ON_AUTO_LOGIN_NOTICE: &[&str] = &[
    "  Not turned on: automatic login couldn't be",
    "  turned off (see the log). y: try again.",
];

/// The daemon couldn't save the vault without the auth key.
pub(super) const ON_STORAGE_NOTICE: &[&str] = &[
    "  Not turned on: the vault couldn't be saved",
    "  (see the log).",
];

/// The daemon refused to turn Enhanced security on (another reason).
pub(super) const ON_REFUSED_NOTICE: &[&str] =
    &["  Not turned on: the daemon refused it (see the log)."];

/// Turning Enhanced security on lost its answer.
pub(super) const ON_UNKNOWN_NOTICE: &[&str] = &[
    "  No answer: whether Enhanced security came on",
    "  isn't known yet. See Settings.",
];

/// Enhanced security was refused, but the automatic-login-off step
/// before it lost its answer.
pub(super) const ON_AUTO_UNKNOWN_NOTICE: &[&str] = &[
    "  Not turned on. Whether automatic login went",
    "  off isn't known yet: see Settings.",
];

/// Turning Enhanced security off lost its answer.
pub(super) const OFF_UNKNOWN_NOTICE: &[&str] = &[
    "  No answer: whether Enhanced security went off",
    "  isn't known yet. See Settings.",
];

/// Automatic login went off for Enhanced security, which then failed:
/// said in the log and in the Enhanced popup (opened again for it).
pub(super) fn report_half_enhanced(app: &mut App, e: &IpcErrors) {
    // a lost answer may still turn it on, so the key is never put back
    let lines = if answer_lost(e) {
        app.push_log(
            "[ WARN] Automatic login is off now; whether Enhanced security came on isn't known yet: see Settings",
        );
        UNKNOWN_DONE_NOTICE
    } else {
        log_half_done(app);
        HALF_DONE_NOTICE
    };
    app.enhanced_notice = Some(EnhancedNotice { on: true, lines });
    show_enhanced_notice(app);
}

fn log_half_done(app: &mut App) {
    app.push_log(
        "[ERROR] Automatic login is off now, but Enhanced security stayed off: turn it on again (Settings > Enhanced security)",
    );
}

/// Turning Enhanced security off failed: said in its popup (opened again
/// for it), where the user looked, with the reason.
pub(super) fn report_enhanced_off_refused(app: &mut App, e: &IpcErrors) {
    let lines = match e {
        IpcErrors::Daemon(DaemonError::StorageFailed) => OFF_STORAGE_NOTICE,
        e if answer_lost(e) => OFF_UNKNOWN_NOTICE,
        _ => OFF_REFUSED_NOTICE,
    };
    app.enhanced_notice = Some(EnhancedNotice { on: false, lines });
    show_enhanced_notice(app);
}

/// Turning Enhanced security on failed while automatic login isn't known
/// to be off (it stayed on, or `auto_login_unknown`: its answer was lost):
/// said in its popup (opened again for it), where the user looked, with
/// the reason; the log has the details.
pub(super) fn report_enhanced_on_refused(app: &mut App, auto_login_unknown: bool, e: &IpcErrors) {
    let lines = match e {
        e if answer_lost(e) => ON_UNKNOWN_NOTICE,
        // the next status settles it (half-done once automatic login is off)
        _ if auto_login_unknown => ON_AUTO_UNKNOWN_NOTICE,
        IpcErrors::Daemon(DaemonError::AutoLoginConflict) => ON_AUTO_LOGIN_NOTICE,
        IpcErrors::Daemon(DaemonError::StorageFailed) => ON_STORAGE_NOTICE,
        _ => ON_REFUSED_NOTICE,
    };
    app.enhanced_notice = Some(EnhancedNotice { on: true, lines });
    show_enhanced_notice(app);
}

/// "Enhanced on" that lost its automatic-login-off answer: Enhanced on
/// settles it; automatic login off with Enhanced still off is the
/// half-done case (said like a refused Enhanced); still on, it waits (a
/// removal may still be running). The key is never put back.
fn settle_enhanced_on(app: &mut App, status: &Status) {
    if !app.enhanced_unsettled {
        return;
    }
    if status.enhanced {
        app.enhanced_unsettled = false;
    } else if !status.auto_login {
        // a snapshot only: the change may still be running, so the current
        // settings are said, not that the attempt failed (Enhanced coming
        // on later closes the notice)
        app.enhanced_unsettled = false;
        app.push_log(
            "[ WARN] No answer from the daemon: automatic login and Enhanced security both show off right now (Settings > Enhanced security to try again)",
        );
        app.enhanced_notice = Some(EnhancedNotice {
            on: true,
            lines: NOW_OFF_NOTICE,
        });
    }
}

/// A reset asked for because the vault was outdated, while a vault of
/// this version is there now (a backup restored, locked or already
/// unlocked): its reason is gone, so it is cancelled and the typed word
/// wiped. One opened from Settings for its own sake stays.
fn cancel_outdated_reset(app: &mut App, status: &Status) {
    if app.active_popup != ActivePopup::ConfirmReset {
        app.reset_for_outdated = false;
        return;
    }
    let current_vault = (status.locked || status.saved) && !status.vault_outdated;
    if app.reset_for_outdated && current_vault {
        clear_input(app);
        app.active_popup = ActivePopup::None;
        app.reset_for_outdated = false;
        app.push_log("[ INFO] Reset cancelled: the saved keys are of this version again");
    }
}

/// Opens the Enhanced popup for a pending notice, never over another
/// popup (it waits for the next refresh).
pub(super) fn show_enhanced_notice(app: &mut App) {
    if let Some(notice) = app.enhanced_notice
        && app.active_popup == ActivePopup::None
    {
        app.enhanced_scroll = 0;
        app.active_popup = ActivePopup::ConfirmEnhanced(notice.on);
    }
}

/// Shows the pairing the daemon reports. Never on top of another popup (a
/// half-typed password stays untouched): it waits for the next refresh. A
/// shown prompt that the daemon no longer has expired and is closed.
pub(super) fn show_pairing(app: &mut App, pairing: Option<PairingPrompt>) {
    match (&app.active_popup, pairing) {
        // the whole prompt, not just the id: ids start again after a
        // daemon restart, and the user must see the code they answer
        (ActivePopup::Pairing(shown), Some(prompt)) if *shown == prompt => {}
        (ActivePopup::Pairing(_) | ActivePopup::None, Some(prompt)) => {
            app.push_log(format!(
                "[ INFO] {} wants to pair: compare the code with the other device",
                prompt.name
            ));
            app.active_popup = ActivePopup::Pairing(prompt);
        }
        (ActivePopup::Pairing(_), None) => {
            app.push_log("[ WARN] The pairing request expired");
            app.active_popup = ActivePopup::None;
        }
        _ => {}
    }
}

/// Shows the auth and data key fields as set or not (what the daemon has).
pub(super) fn set_key_flags(app: &mut App, auth: bool, data: bool) {
    for (label, configured) in [(AUTH_KEY_LABEL, auth), (DATA_KEY_LABEL, data)] {
        if let Some(s) = app.setting_mut(label) {
            s.kind = SettingKind::Secret { configured };
        }
    }
}

/// What a paired device's state means, for the Devices tab.
pub(super) fn peer_state_text(state: PeerState) -> (&'static str, Color) {
    match state {
        PeerState::Unknown => ("not contacted yet", Color::DarkGray),
        PeerState::Ok => ("connected, passwords match", Color::Green),
        PeerState::AuthPasswordDiffers => {
            ("incorrect password (auth password differs)", Color::Red)
        }
        PeerState::DataPasswordDiffers => {
            ("incorrect password (data password differs)", Color::Red)
        }
        PeerState::Unreachable => ("not reachable at its last address", Color::Yellow),
    }
}

/// Logs once when a paired device starts showing an incorrect password.
pub(super) fn log_peer_changes(app: &mut App, peers: &[PeerInfo]) {
    for peer in peers {
        let before = app
            .peers
            .iter()
            .find(|old| old.fingerprint == peer.fingerprint)
            .map(|old| old.state);
        if before == Some(peer.state) {
            continue;
        }
        let which = match peer.state {
            PeerState::AuthPasswordDiffers => "auth",
            PeerState::DataPasswordDiffers => "data",
            PeerState::Unknown | PeerState::Ok | PeerState::Unreachable => continue,
        };
        app.push_log(format!(
            "[ WARN] {}: incorrect password. The {which} password differs between this device and it: \
             set the same one on both",
            peer.name
        ));
    }
}
