//! Drawing: the tabs, the status bar and every popup.

use super::*;

// ── Rendering ─────────────────────────────────────────────────────────────────

/// Draws the whole screen: header, the active tab, the status bar, and the
/// popup on top if one is open.
pub(super) fn ui(frame: &mut Frame, app: &mut App) {
    let area = frame.area();

    // two status lines: the daemon's state above, the keys below, so a long
    // state never covers the keys the user needs
    let [header, content, statusbar] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .areas(area);

    render_header(frame, header, app);
    render_content(frame, content, app);
    render_statusbar(frame, statusbar, app);

    match app.active_popup.clone() {
        ActivePopup::Pairing(prompt) => render_pairing_popup(frame, area, &prompt),
        ActivePopup::EditSetting => render_edit_setting_popup(frame, area, app),
        ActivePopup::SecurityWarning { idx } => {
            render_security_warning_popup(frame, area, idx, app)
        }
        ActivePopup::ConfirmPasswordChange(kind) => render_confirm_change_popup(frame, area, kind),
        ActivePopup::JoinGroup(step) => render_join_popup(frame, area, step, app),
        ActivePopup::ConfirmForget(peer) => render_confirm_forget_popup(frame, area, &peer),
        ActivePopup::ConfirmReset => render_confirm_reset_popup(frame, area, app),
        ActivePopup::Unlock => render_unlock_popup(frame, area, app),
        ActivePopup::UnlockBoth(step) => render_unlock_both_popup(frame, area, step, app),
        ActivePopup::ConfirmEnhanced(on) => render_confirm_enhanced_popup(frame, area, on, app),
        ActivePopup::VaultOutdated => render_vault_outdated_popup(frame, area),
        ActivePopup::DeviceAddress => render_address_popup(frame, area, app),
        ActivePopup::None => {}
    }
}

/// The tab bar.
pub(super) fn render_header(frame: &mut Frame, area: Rect, app: &App) {
    let tabs = Tabs::new(["  Devices  ", "  Settings  ", "  Logs  "])
        .block(
            Block::bordered()
                .title(" CesaConn ")
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Rounded),
        )
        .select(match app.active_tab {
            Tab::Devices => 0,
            Tab::Settings => 1,
            Tab::Logs => 2,
        })
        .style(Style::default().fg(Color::DarkGray))
        .highlight_style(
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        );

    frame.render_widget(tabs, area);
}

/// The active tab.
pub(super) fn render_content(frame: &mut Frame, area: Rect, app: &mut App) {
    match app.active_tab {
        Tab::Devices => render_devices(frame, area, app),
        Tab::Settings => render_settings(frame, area, app),
        Tab::Logs => render_logs(frame, area, app),
    }
}

/// Devices: the daemon's paired devices with their state, the selected
/// one's details, what is going on, and the keys.
pub(super) fn render_devices(frame: &mut Frame, area: Rect, app: &mut App) {
    let [list_area, detail_area] =
        Layout::horizontal([Constraint::Percentage(40), Constraint::Percentage(60)]).areas(area);

    // paired devices come from the daemon (public data only)
    let paired: Vec<ListItem> = if app.peers.is_empty() {
        vec![ListItem::new(Span::styled(
            "  none yet: n adds one",
            Style::default().fg(Color::DarkGray),
        ))]
    } else {
        app.peers
            .iter()
            .map(|p| {
                // the marker's colour is the connection state
                let (_, color) = peer_state_text(p.state);
                ListItem::new(Line::from(vec![
                    Span::styled("◆ ", Style::default().fg(color)),
                    Span::raw(p.name.as_str()),
                ]))
            })
            .collect()
    };

    let list = List::new(paired)
        .block(
            Block::bordered()
                .title(" Paired devices ")
                .border_type(BorderType::Rounded),
        )
        .highlight_style(
            Style::default()
                .bg(Color::DarkGray)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▶ ");
    frame.render_stateful_widget(list, list_area, &mut app.peer_list_state);

    let mut lines = vec![Line::from("")];
    match app.selected_peer() {
        Some(peer) => {
            lines.push(Line::from(vec![
                Span::styled("  Name        : ", Style::default().fg(Color::DarkGray)),
                Span::styled(peer.name.as_str(), Style::default().fg(Color::Cyan)),
            ]));
            lines.push(Line::from(vec![
                Span::styled("  Fingerprint : ", Style::default().fg(Color::DarkGray)),
                Span::raw(fingerprint_hex(&peer.fingerprint)),
            ]));
            let (state, color) = peer_state_text(peer.state);
            lines.push(Line::from(vec![
                Span::styled("  Connection  : ", Style::default().fg(Color::DarkGray)),
                Span::styled(state, Style::default().fg(color)),
            ]));
        }
        None => lines.push(Line::from(Span::styled(
            "  No paired device yet",
            Style::default().fg(Color::DarkGray),
        ))),
    }

    // what this device is doing right now, from the daemon's status
    let (activity, color) = match &app.daemon {
        DaemonState::Up(s) if s.joining => (
            "Joining a group: compare the code when it appears (x cancels)",
            Color::Yellow,
        ),
        DaemonState::Up(s) if s.adding_device && s.other_group_nearby => (
            "A device nearby is in another group: reset it, then n there joins",
            Color::Red,
        ),
        DaemonState::Up(s) if s.adding_device => (
            "Add device is open: visible to new devices (x stops it)",
            Color::Yellow,
        ),
        DaemonState::Up(s) if s.network_running => {
            ("Sync on: paired devices can connect", Color::Green)
        }
        DaemonState::Up(s) if s.locked && s.vault_outdated => (
            "Saved keys of an older version: Settings > Reset this device",
            Color::Red,
        ),
        DaemonState::Up(s) if s.locked => ("Locked: Settings > Data key unlocks it", Color::Yellow),
        DaemonState::Up(s) if is_fresh(s) => (
            "New device: n joins a group (or set both passwords to start one)",
            Color::Cyan,
        ),
        DaemonState::Up(s) if s.sync_enabled => (
            "Sync on, but networking failed: see the daemon log",
            Color::Red,
        ),
        DaemonState::Up(_) => ("Sync off: Settings > Sync", Color::DarkGray),
        _ => ("Daemon not reachable", Color::DarkGray),
    };
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("  {activity}"),
        Style::default().fg(color),
    )));
    lines.push(Line::from(""));
    // two short lines: one long one was cut off on narrower terminals
    for keys in [
        "  n: add device / join    a: by IP (VPN)",
        "  x: stop / cancel        d: forget",
    ] {
        lines.push(Line::from(Span::styled(
            keys,
            Style::default().fg(Color::DarkGray),
        )));
    }

    // wrapped, not cut: long states and key help stay readable when narrow
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::bordered()
                .title(" Details ")
                .border_type(BorderType::Rounded),
        ),
        detail_area,
    );
}

/// Settings: every setting with its value from the daemon.
pub(super) fn render_settings(frame: &mut Frame, area: Rect, app: &App) {
    let outer_block = Block::bordered()
        .title(" Settings ")
        .border_type(BorderType::Rounded);
    let inner = outer_block.inner(area);
    frame.render_widget(outer_block, area);

    let [_, list_area] = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(inner);

    const LABEL_WIDTH: usize = 30;
    let settings = app.active_settings();
    let items: Vec<ListItem> = settings
        .iter()
        .enumerate()
        .map(|(i, s)| {
            let selected = i == app.settings_selected;
            let label_style = if selected {
                Style::default()
                    .fg(Color::White)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Reset)
            };
            let (val_str, val_color) = s.display_value();
            let label = format!("  {:<LABEL_WIDTH$}", s.label);
            ListItem::new(Line::from(vec![
                Span::styled(label, label_style),
                Span::styled(val_str, Style::default().fg(val_color)),
            ]))
        })
        .collect();

    let mut list_state = ListState::default();
    list_state.select(Some(app.settings_selected));

    frame.render_stateful_widget(
        List::new(items)
            .highlight_style(Style::default().bg(Color::DarkGray))
            .highlight_symbol("▶ "),
        list_area,
        &mut list_state,
    );
}

/// `text` in pieces of at most `width` columns (0 acts as 1), cut after the
/// last space that fits, else mid-word. Nothing is dropped: the pieces
/// joined are `text`.
pub(super) fn wrap_to_width(text: &str, width: usize) -> Vec<&str> {
    let mut pieces = Vec::new();
    let mut rest = text;

    while let Some(cut) = next_cut(rest, width) {
        let Some((piece, tail)) = rest.split_at_checked(cut) else {
            break;
        };
        pieces.push(piece);
        rest = tail;
    }
    // a char wider than `width` at the very end leaves nothing over
    if !rest.is_empty() || pieces.is_empty() {
        pieces.push(rest);
    }
    pieces
}

/// Where to cut `text` so the first piece fits `width` columns: after the
/// last space that fits, else before the first char that doesn't (always
/// at least one char, so wrapping ends). `None` if all of it fits.
fn next_cut(text: &str, width: usize) -> Option<usize> {
    use unicode_width::UnicodeWidthChar;

    let mut cols = 0usize;
    let mut after_space = None;
    for (i, c) in text.char_indices() {
        let w = c.width().unwrap_or(0);
        if cols.saturating_add(w) > width {
            let hard = if i == 0 { c.len_utf8() } else { i };
            return Some(after_space.unwrap_or(hard));
        }
        cols = cols.saturating_add(w);
        if c == ' ' {
            after_space = Some(i.saturating_add(1));
        }
    }
    None
}

/// Logs: the log lines coloured by level, following the newest unless
/// scrolled up.
pub(super) fn render_logs(frame: &mut Frame, area: Rect, app: &mut App) {
    let inner_height = usize::from(area.height.saturating_sub(2));
    let inner_width = usize::from(area.width.saturating_sub(2));

    // wrapped here, not by the Paragraph: the scroll counts screen rows, so
    // following the newest line needs the real number of rows
    let lines: Vec<Line> = app
        .logs
        .iter()
        .flat_map(|entry| {
            let color = if entry.contains("ERROR") {
                Color::Red
            } else if entry.contains("WARN") {
                Color::Yellow
            } else if entry.contains("DEBUG") {
                Color::DarkGray
            } else {
                Color::Reset
            };
            let style = Style::default().fg(color);
            wrap_to_width(entry, inner_width)
                .into_iter()
                .map(move |piece| Line::from(Span::styled(piece, style)))
        })
        .collect();

    if app.log_follow {
        app.log_scroll = to_u16(lines.len().saturating_sub(inner_height));
    }

    let title = if app.log_follow {
        " Logs [follow] "
    } else {
        " Logs "
    };

    frame.render_widget(
        Paragraph::new(lines)
            .block(
                Block::bordered()
                    .title(title)
                    .border_type(BorderType::Rounded),
            )
            .scroll((app.log_scroll, 0)),
        area,
    );
}

/// The two-line status bar: the daemon's state and the keys of the tab.
pub(super) fn render_statusbar(frame: &mut Frame, area: Rect, app: &App) {
    let help = match app.active_tab {
        Tab::Devices => " q:Quit  Tab:Switch  ↑↓:Select  n:Add/Join  a:By IP  x:Stop  d:Forget ",
        Tab::Settings => " q:Quit  Tab:Switch  ↑↓:Navigate  Enter:Edit ",
        Tab::Logs => " q:Quit  Tab:Switch  ↑↓:Scroll  f:Follow ",
    };

    let (daemon_str, daemon_color) = match &app.daemon {
        DaemonState::Unknown => ("daemon: …".to_owned(), Color::DarkGray),
        DaemonState::Up(s) if s.locked && s.unlock_wait_secs > 0 => (
            format!(
                "daemon: locked, too many wrong passwords: try again in {} s",
                s.unlock_wait_secs
            ),
            Color::Red,
        ),
        DaemonState::Up(s) if s.locked && s.vault_outdated => (
            "daemon: saved keys of an older version, reset this device".to_owned(),
            Color::Red,
        ),
        DaemonState::Up(s) if s.locked && s.enhanced => (
            "daemon: locked, enter both passwords".to_owned(),
            Color::Yellow,
        ),
        DaemonState::Up(s) if s.locked => (
            "daemon: locked, enter the data password".to_owned(),
            Color::Yellow,
        ),
        DaemonState::Up(s) => (
            format!(
                "daemon: keys {}/2 {}, network {}, {} paired",
                u8::from(s.auth_key_set).saturating_add(u8::from(s.data_key_set)),
                if s.saved {
                    "(saved, encrypted)"
                } else {
                    "(memory only)"
                },
                match (s.network_running, s.adding_device, s.sync_enabled) {
                    _ if s.joining => "joining a group",
                    (true, true, _) => "on, adding a device",
                    (true, false, _) => "on",
                    // switched on, but the listener couldn't start (see the daemon log)
                    (false, _, true) => "failed",
                    (false, _, false) => "off",
                },
                s.trusted_peers
            ),
            Color::Green,
        ),
        DaemonState::Down(_) => ("daemon: not reachable".to_owned(), Color::Yellow),
        DaemonState::NoLink => ("daemon: link stopped".to_owned(), Color::Red),
    };

    let status_str = format!(" {daemon_str}");

    // each on its own full-width line: the state can be as long as it
    // needs (it is cut at the edge), the keys are never covered
    let [status_area, help_area] =
        Layout::vertical([Constraint::Length(1), Constraint::Length(1)]).areas(area);

    frame.render_widget(
        Paragraph::new(status_str).style(Style::default().fg(daemon_color)),
        status_area,
    );
    frame.render_widget(
        Paragraph::new(help).style(Style::default().fg(Color::DarkGray)),
        help_area,
    );
}

/// A new device asks to pair: the code to compare, then y / n.
pub(super) fn render_pairing_popup(frame: &mut Frame, area: Rect, prompt: &PairingPrompt) {
    let w = 68u16.min(area.width);
    let h = 13u16.min(area.height);
    let popup = centered_rect(area, w, h);

    let cells = pairing_code_cells(prompt);
    let code_style = Style::default()
        .fg(Color::Cyan)
        .add_modifier(Modifier::BOLD);
    // two rows of four, each cell padded so the columns line up
    let code_line = |row: &[String]| {
        Line::from(Span::styled(
            format!(
                "  {}",
                row.iter()
                    .map(|cell| format!("{cell:<14}"))
                    .collect::<String>()
            ),
            code_style,
        ))
    };
    let (first, second) = cells.split_at(cells.len().min(4));

    let lines = vec![
        Line::from(""),
        Line::from(vec![
            Span::styled("  ", Style::default()),
            Span::styled(prompt.name.as_str(), Style::default().fg(Color::Yellow)),
            Span::raw(" wants to pair with this device."),
        ]),
        Line::from("  Check that the other device shows exactly this code:"),
        Line::from(""),
        code_line(first),
        code_line(second),
        Line::from(""),
        Line::from(Span::styled(
            "  Different code, or you didn't start this? Reject it.",
            Style::default().fg(Color::DarkGray),
        )),
        Line::from(vec![
            Span::styled(
                "  y",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                ": they match, pair   ",
                Style::default().fg(Color::DarkGray),
            ),
            Span::styled(
                "n/Esc",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::styled(": reject", Style::default().fg(Color::DarkGray)),
        ]),
        Line::from(Span::styled(
            "  No answer within 60 s rejects.",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(" Pair new device? ")
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Double)
                .style(Style::default().fg(Color::Cyan)),
        ),
        popup,
    );
}

/// The password popup: one star per typed character and, for a new
/// password, a line counting characters against the minimum (yellow while
/// short, green when long enough, red after Enter on a short one).
pub(super) fn render_edit_setting_popup(frame: &mut Frame, area: Rect, app: &App) {
    let Some(setting) = app.active_settings().get(app.settings_selected) else {
        return;
    };

    // masked because it is a password field, whatever the setting's kind
    // says right now (a refresh can change it while the popup is open)
    let is_secret = selected_key_kind(app).is_some()
        || matches!(
            setting.kind,
            SettingKind::Secret { .. } | SettingKind::Locked
        );
    let full_input = if is_secret {
        // one star per character, the byte length would leak more than the length
        "*".repeat(app.input_buf.chars().count())
    } else {
        app.input_buf.to_string()
    };

    // a new password: how many characters so far against the minimum (an
    // unlock takes the existing password, any length)
    let typed = app.input_buf.chars().count();
    let hint = match setting.kind {
        SettingKind::Secret { .. } if app.password_too_short && typed < MIN_NEW_PASSWORD_LEN => {
            Some(Line::from(Span::styled(
                format!(
                    " Too short ({typed}/{MIN_NEW_PASSWORD_LEN}): at least {MIN_NEW_PASSWORD_LEN} characters"
                ),
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            )))
        }
        SettingKind::Secret { .. } if typed < MIN_NEW_PASSWORD_LEN => {
            Some(Line::from(Span::styled(
                format!(
                    " {typed}/{MIN_NEW_PASSWORD_LEN} characters (at least {MIN_NEW_PASSWORD_LEN})"
                ),
                Style::default().fg(Color::Yellow),
            )))
        }
        SettingKind::Secret { .. } => Some(Line::from(Span::styled(
            format!(" {typed} characters: long enough"),
            Style::default().fg(Color::Green),
        ))),
        _ => None,
    };

    let title = format!(" Edit: {} ", setting.label);
    let w = to_u16(title.len())
        .saturating_add(10)
        .max(60)
        .min(area.width);
    let h = if hint.is_some() { 6u16 } else { 5u16 }.min(area.height);
    let popup = centered_rect(area, w, h);
    // borders, the space before it and the cursor cell
    let display_input = fit_tail(&full_input, w.saturating_sub(4));

    let mut lines = vec![Line::from(format!(" {display_input}"))];
    lines.extend(hint);

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(title)
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Double)
                .style(Style::default().fg(Color::Cyan)),
        ),
        popup,
    );

    frame.set_cursor_position((
        popup
            .x
            .saturating_add(2)
            .saturating_add(to_u16(display_input.chars().count())),
        popup.y.saturating_add(1),
    ));
}

/// The address popup: what was typed, in red why it can't be used after
/// Enter, and what the other device must do.
pub(super) fn render_address_popup(frame: &mut Frame, area: Rect, app: &App) {
    let typed = app.input_buf.to_string();

    let w = 66u16.min(area.width);
    let h = 8u16.min(area.height);
    let popup = centered_rect(area, w, h);

    let status = if app.address_invalid {
        Line::from(Span::styled(
            "  Not usable: an IPv4 address like 10.0.0.5, no name, no port",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ))
    } else {
        Line::from(Span::styled(
            "  On that device: Devices > n (Add device) too.",
            Style::default().fg(Color::DarkGray),
        ))
    };

    let lines = vec![
        Line::from(Span::styled(
            "  The other device's IPv4 address (e.g. its VPN address):",
            Style::default().fg(Color::Cyan),
        )),
        Line::from(format!("  {typed}")),
        Line::from(""),
        status,
        Line::from(Span::styled(
            "  Enter: connect   Esc: cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(" Device on another network ")
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Double)
                .style(Style::default().fg(Color::Cyan)),
        ),
        popup,
    );

    frame.set_cursor_position((
        popup
            .x
            .saturating_add(3)
            .saturating_add(to_u16(typed.chars().count())),
        popup.y.saturating_add(2),
    ));
}

/// Joining a group: the auth, then the data password (one star per
/// character).
pub(super) fn render_join_popup(frame: &mut Frame, area: Rect, step: JoinStep, app: &App) {
    let (title, which) = match step {
        JoinStep::Auth => (" Join a group (1/2) ", "auth"),
        JoinStep::Data => (" Join a group (2/2) ", "data"),
    };

    let w = 64u16.min(area.width);
    let h = 8u16.min(area.height);
    let popup = centered_rect(area, w, h);
    // borders, the indent and the cursor cell
    let stars = stars_in(app, w.saturating_sub(5));

    let first = match app.join_at {
        Some(at) => format!("  Through {at}: Devices > n (Add device) there."),
        None => "  On a device of the group: Devices > n (Add device) first.".to_owned(),
    };
    let lines = vec![
        Line::from(Span::styled(first, Style::default().fg(Color::DarkGray))),
        Line::from(Span::styled(
            format!("  The group's {which} password:"),
            Style::default().fg(Color::Cyan),
        )),
        Line::from(format!("  {stars}")),
        Line::from(""),
        Line::from(Span::styled(
            "  Enter: next   Esc: cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(title)
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Double)
                .style(Style::default().fg(Color::Cyan)),
        ),
        popup,
    );

    frame.set_cursor_position((
        popup
            .x
            .saturating_add(3)
            .saturating_add(to_u16(stars.len())),
        popup.y.saturating_add(3),
    ));
}

/// "Change the password?" before a set password is replaced.
pub(super) fn render_confirm_change_popup(frame: &mut Frame, area: Rect, kind: KeyKind) {
    let name = match kind {
        KeyKind::Auth => "auth",
        KeyKind::Data => "data",
    };

    let w = 60u16.min(area.width);
    let h = 9u16.min(area.height);
    let popup = centered_rect(area, w, h);

    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!("  Change the {name} password?"),
            Style::default().fg(Color::Yellow),
        )),
        Line::from(Span::styled(
            "  Every paired device must use the same new password,",
            Style::default().fg(Color::Yellow),
        )),
        Line::from(Span::styled(
            "  or it stops syncing with this one.",
            Style::default().fg(Color::Yellow),
        )),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "  y",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::styled(": yes, change it   ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                "Esc/n",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(": cancel", Style::default().fg(Color::DarkGray)),
        ]),
    ];

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(" Are you sure? ")
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Double)
                .style(Style::default().fg(Color::Yellow)),
        ),
        popup,
    );
}

/// The data password that unlocks the saved keys after a daemon restart.
pub(super) fn render_unlock_popup(frame: &mut Frame, area: Rect, app: &App) {
    let intro = [(
        "  The saved keys are locked (the daemon restarted).",
        Style::default().fg(Color::Yellow),
    )];
    render_password_popup(
        frame,
        area,
        app,
        " Unlock ",
        &intro,
        "  Data password:",
        "  Enter: unlock    Esc: later (Settings > Data key)",
    );
}

/// An unlock prompt: `intro`, the field's label, the red reason, the
/// stars and the keys. Every line is wrapped to the popup's width here and
/// the height follows, so on a narrow terminal nothing is cut and the
/// cursor stays on the stars' row.
fn render_password_popup(
    frame: &mut Frame,
    area: Rect,
    app: &App,
    title: &str,
    intro: &[(&str, Style)],
    label: &str,
    help: &str,
) {
    let w = 60u16.min(area.width);
    // inside the borders
    let inner = usize::from(w.saturating_sub(2));
    // borders, the indent and the cursor cell
    let stars = stars_in(app, w.saturating_sub(5));

    let mut lines: Vec<Line<'static>> = Vec::new();
    let push = |text: &str, style: Style, lines: &mut Vec<Line<'static>>| {
        for piece in wrap_to_width(text, inner) {
            lines.push(Line::from(Span::styled(piece.to_owned(), style)));
        }
    };
    for (text, style) in intro {
        push(text, *style, &mut lines);
    }
    push(label, Style::default().fg(Color::Reset), &mut lines);
    if let Some(reason) = unlock_error_text(app) {
        push(&reason, Style::default().fg(Color::Red), &mut lines);
    } else {
        lines.push(Line::from(""));
    }
    let stars_row = lines.len();
    lines.push(Line::from(format!("  {stars}")));
    lines.push(Line::from(""));
    push(help, Style::default().fg(Color::DarkGray), &mut lines);

    let h = to_u16(lines.len().saturating_add(2)).min(area.height);
    let popup = centered_rect(area, w, h);

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(title.to_owned())
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Double)
                .style(Style::default().fg(Color::Cyan)),
        ),
        popup,
    );

    // on the stars' row, never below the popup's last inside row
    let last_inside = popup.y.saturating_add(popup.height.saturating_sub(2));
    let row = popup
        .y
        .saturating_add(1)
        .saturating_add(to_u16(stars_row))
        .min(last_inside);
    frame.set_cursor_position((
        popup
            .x
            .saturating_add(3)
            .saturating_add(to_u16(stars.len())),
        row,
    ));
}

/// "Forget this device?" (y / n), and that it can still pair again.
pub(super) fn render_confirm_forget_popup(frame: &mut Frame, area: Rect, peer: &PeerInfo) {
    let w = 64u16.min(area.width);
    let h = 10u16.min(area.height);
    let popup = centered_rect(area, w, h);

    let yellow = Style::default().fg(Color::Yellow);
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            format!(
                "  Forget {} ({})?",
                peer.name,
                fingerprint_hex(&peer.fingerprint)
            ),
            yellow,
        )),
        Line::from(Span::styled(
            "  It can't connect to this device any more.",
            yellow,
        )),
        Line::from(Span::styled(
            "  It still knows the group passwords: it can pair again",
            yellow,
        )),
        Line::from(Span::styled("  if you accept it in Add device.", yellow)),
        Line::from(""),
        Line::from(vec![
            Span::styled(
                "  y",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::styled(": forget   ", Style::default().fg(Color::DarkGray)),
            Span::styled(
                "Esc/n",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(": cancel", Style::default().fg(Color::DarkGray)),
        ]),
    ];

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(" Forget device ")
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Double)
                .style(yellow),
        ),
        popup,
    );
}

/// "Reset this device?": the user types `RESET`.
pub(super) fn render_confirm_reset_popup(frame: &mut Frame, area: Rect, app: &App) {
    let w = 66u16.min(area.width);
    let h = 13u16.min(area.height);
    let popup = centered_rect(area, w, h);

    let red = Style::default().fg(Color::Red);
    let lines = vec![
        Line::from(""),
        Line::from(Span::styled(
            "  Reset this device? It leaves its group.",
            red,
        )),
        Line::from(Span::styled(
            "  Deleted: both keys, the encrypted vault, the automatic",
            red,
        )),
        Line::from(Span::styled(
            "  login key and every paired device. Others keep theirs.",
            red,
        )),
        Line::from(Span::styled(
            "  Afterwards: n on Devices joins a group again.",
            Style::default().fg(Color::Reset),
        )),
        Line::from(""),
        Line::from(Span::styled(
            format!("  Type {RESET_WORD} and press Enter:"),
            Style::default().fg(Color::Reset),
        )),
        Line::from(Span::styled(
            format!("  > {}", app.input_buf.as_str()),
            Style::default().fg(Color::Cyan),
        )),
        Line::from(""),
        Line::from(Span::styled(
            "  Esc: cancel",
            Style::default().fg(Color::DarkGray),
        )),
    ];

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(" Reset device ")
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Double)
                .style(red),
        ),
        popup,
    );
}

/// The automatic-login warning: what keeping `d_key` in the keychain
/// means, then y / n.
pub(super) fn render_security_warning_popup(frame: &mut Frame, area: Rect, idx: usize, app: &App) {
    let Some(setting) = app.settings.get(idx) else {
        return;
    };
    let Some(warn_msg) = setting.warn_message else {
        return;
    };

    let w = 60u16.min(area.width);
    let h = 11u16.min(area.height);
    let popup = centered_rect(area, w, h);

    let mut lines = vec![Line::from("")];
    for msg_line in warn_msg.lines() {
        lines.push(Line::from(Span::styled(
            format!("  {}", msg_line),
            Style::default().fg(Color::Yellow),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  Enable anyway?",
        Style::default().fg(Color::Reset),
    )));
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        Span::styled(
            "  y",
            Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
        ),
        Span::styled(": confirm   ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            "Esc/n",
            Style::default()
                .fg(Color::Green)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(": cancel", Style::default().fg(Color::DarkGray)),
    ]));

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).block(
            Block::bordered()
                .title(" ⚠ Security Warning ")
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Double)
                .style(Style::default().fg(Color::Yellow)),
        ),
        popup,
    );
}

/// The end of `typed` that fits in `room` cells, so a long input stays on
/// its one line and the cursor inside the popup: a leading `<` shows that
/// the start scrolled out. The whole input is still what gets sent.
pub(super) fn fit_tail(typed: &str, room: u16) -> String {
    let room = usize::from(room);
    let count = typed.chars().count();
    if count <= room {
        return typed.to_owned();
    }
    let keep = room.saturating_sub(1);
    let tail: String = typed.chars().skip(count.saturating_sub(keep)).collect();
    if room == 0 {
        String::new()
    } else {
        format!("<{tail}")
    }
}

/// One star per typed character (the byte length would leak more than the
/// length), cut to `room` cells like [`fit_tail`].
fn stars_in(app: &App, room: u16) -> String {
    fit_tail(&"*".repeat(app.input_buf.chars().count()), room)
}

/// The red reason of an unlock prompt: the wait while the daemon refuses
/// unlocks, else why the last try failed (`None` when nothing did).
fn unlock_error_text(app: &App) -> Option<String> {
    match (unlock_wait(app), app.unlock_error) {
        (secs @ 1.., _) => Some(format!("  Too many wrong passwords: wait {secs} s.")),
        (_, Some(reason)) => Some(format!("  {reason}")),
        (_, None) => None,
    }
}

/// Enhanced security's unlock: the auth password, then the data password
/// (one star per character).
pub(super) fn render_unlock_both_popup(frame: &mut Frame, area: Rect, step: JoinStep, app: &App) {
    // Enter moves on from the auth password, and unlocks from the data one
    let (title, which, help) = match step {
        JoinStep::Auth => (
            " Unlock (1/2) ",
            "  Auth password:",
            "  Enter: next    Esc: later (Settings > Data key)",
        ),
        JoinStep::Data => (
            " Unlock (2/2) ",
            "  Data password:",
            "  Enter: unlock    Esc: later (Settings > Data key)",
        ),
    };
    let intro = [
        (
            "  The saved keys are locked (the daemon restarted).",
            Style::default().fg(Color::Yellow),
        ),
        (
            "  Enhanced security: both passwords unlock them.",
            Style::default().fg(Color::DarkGray),
        ),
    ];
    render_password_popup(frame, area, app, title, &intro, which, help);
}

/// "Turn Enhanced security on / off?": what it changes, then y / n. The
/// question, a notice, the automatic-login warning, a refusal and the keys
/// always show; on a small terminal the explanation scrolls (Up / Down)
/// between them, and a terminal too small even for those refuses y (said
/// in red) until it is bigger.
pub(super) fn render_confirm_enhanced_popup(
    frame: &mut Frame,
    area: Rect,
    on: bool,
    app: &mut App,
) {
    let yellow = Style::default().fg(Color::Yellow);
    let gray = Style::default().fg(Color::DarkGray);
    let red = Style::default().fg(Color::Red);

    let mut head: Vec<(String, Style)> = Vec::new();
    let mut body: Vec<(String, Style)> = Vec::new();
    let mut tail: Vec<(String, Style)> = Vec::new();
    if on {
        head.push((
            "  Turn Enhanced security on? (recommended)".to_owned(),
            Style::default().fg(Color::Green),
        ));
    } else {
        head.push(("  Turn Enhanced security off?".to_owned(), red));
    }
    let notice = app
        .enhanced_notice
        .filter(|n| n.on == on)
        .map(|n| n.lines)
        .unwrap_or_default();
    head.extend(notice.iter().map(|text| ((*text).to_owned(), red)));
    if on {
        body.extend(
            [
                "  Protects this device's vault: it opens only with both",
                "  passwords, at every start. The auth key is no longer",
                "  saved in it.",
            ]
            .map(|text| (text.to_owned(), yellow)),
        );
        body.extend(
            [
                "  An older Standard copy of the vault (a backup) still",
                "  opens with the data password alone and gives the",
                "  group's auth key (a new device still needs approval",
                "  to pair). If such copies exist, change the auth",
                "  password after.",
            ]
            .map(|text| (text.to_owned(), gray)),
        );
        // also when turning it on was just sent and no status shows it yet
        if auto_login_on(app) || app.auto_login_on_sent {
            tail.push((
                "  Automatic login is turned off first. It stays off even if this fails."
                    .to_owned(),
                red,
            ));
        }
    } else {
        body.extend(
            [
                "  The auth key is saved in this device's vault again:",
                "  the data password alone then opens it and gives the",
                "  group's auth key.",
            ]
            .map(|text| (text.to_owned(), yellow)),
        );
    }
    if let Some(reason) = enhanced_blocker(app) {
        tail.push((format!("  {reason}"), red));
    }

    let w = 62u16.min(area.width);
    // inside the borders; every line is cut to it here, so nothing is
    // cut at the edge and the row counts below are exact
    let inner = usize::from(w.saturating_sub(2));
    let rows = usize::from(area.height.saturating_sub(2));
    let wrap = |items: &[(String, Style)]| -> Vec<Line<'static>> {
        items
            .iter()
            .flat_map(|(text, style)| {
                wrap_to_width(text, inner)
                    .into_iter()
                    .map(|piece| Line::from(Span::styled(piece.to_owned(), *style)))
            })
            .collect()
    };
    let (head, body, tail) = (wrap(&head), wrap(&body), wrap(&tail));
    let help = |more: bool| -> Vec<Line<'static>> {
        let more = if more { "   Up/Down: more" } else { "" };
        let plain = format!("  y: yes   Esc/n: cancel{more}");
        if plain.chars().count() > inner {
            return wrap(&[(plain, gray)]);
        }
        vec![Line::from(vec![
            Span::styled(
                "  y",
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
            ),
            Span::styled(": yes   ", gray),
            Span::styled(
                "Esc/n",
                Style::default()
                    .fg(Color::Green)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!(": cancel{more}"), gray),
        ])]
    };

    let fixed = head.len().saturating_add(tail.len());
    let help_plain = help(false);
    let help_more = help(true);
    // rows left for the explanation without the blank lines, and with the
    // scroll hint
    let room_plain = rows.saturating_sub(fixed.saturating_add(help_plain.len()));
    let room = rows.saturating_sub(fixed.saturating_add(help_more.len()));

    let mut lines = Vec::new();
    if body.len() <= room_plain {
        app.enhanced_cramped = false;
        app.enhanced_scroll = 0;
        // blank lines above and before the keys, where there is room
        let blanks = room_plain.saturating_sub(body.len()) >= 2;
        if blanks {
            lines.push(Line::from(""));
        }
        lines.extend(head);
        lines.extend(body);
        lines.extend(tail);
        if blanks {
            lines.push(Line::from(""));
        }
        lines.extend(help_plain);
    } else if room > 0 {
        // the explanation scrolls, the rest stays put
        app.enhanced_cramped = false;
        let last = to_u16(body.len().saturating_sub(room));
        app.enhanced_scroll = app.enhanced_scroll.min(last);
        lines.extend(head);
        lines.extend(
            body.into_iter()
                .skip(usize::from(app.enhanced_scroll))
                .take(room),
        );
        lines.extend(tail);
        lines.extend(help_more);
    } else {
        // the warning can't be shown: y waits for a bigger terminal
        app.enhanced_cramped = true;
        lines.extend(wrap(&[
            (
                "  Too small to show it all: enlarge the terminal.".to_owned(),
                red,
            ),
            ("  Esc/n: cancel".to_owned(), gray),
        ]));
    }

    let h = to_u16(lines.len().saturating_add(2)).min(area.height);
    let popup = centered_rect(area, w, h);

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::bordered()
                .title(" Enhanced security ")
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Double)
                .style(yellow),
        ),
        popup,
    );
}

/// The saved keys are from an older version: why they can't be opened,
/// and the way out.
pub(super) fn render_vault_outdated_popup(frame: &mut Frame, area: Rect) {
    let red = Style::default().fg(Color::Red);
    let mut lines = vec![Line::from("")];
    for text in [
        "  The saved keys are from an older CesaConn version and",
        "  can't be opened by this one.",
    ] {
        lines.push(Line::from(Span::styled(text, red)));
    }
    lines.push(Line::from(""));
    for text in [
        "  Settings > Reset this device, then n on Devices joins",
        "  your group again (Add device on one of your devices).",
    ] {
        lines.push(Line::from(Span::styled(
            text,
            Style::default().fg(Color::Reset),
        )));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  Enter / Esc: close",
        Style::default().fg(Color::DarkGray),
    )));

    let w = 62u16.min(area.width);
    let h = to_u16(lines.len().saturating_add(2)).min(area.height);
    let popup = centered_rect(area, w, h);

    frame.render_widget(Clear, popup);
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::bordered()
                .title(" Saved keys can't be opened ")
                .title_alignment(Alignment::Center)
                .border_type(BorderType::Double)
                .style(red),
        ),
        popup,
    );
}
