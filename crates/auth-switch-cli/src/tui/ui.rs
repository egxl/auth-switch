use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Clear, Paragraph, Row, Table};
use ratatui::Frame;

use auth_switch_core::provider::{AccountSummary, AuthMode, ProviderId, QuotaWindow};

use super::state::{account_label, StatusKind, TabFilter, TokenBadge, TuiState};

const SPINNERS: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
const BOLD: Modifier = Modifier::BOLD;
const MUTED: Style = Style::new().fg(Color::DarkGray);
const ACCENT: Style = Style::new().fg(Color::Cyan).add_modifier(BOLD);

pub(super) fn render(frame: &mut Frame, state: &mut TuiState, now: i64, tick: usize) {
    let area = frame.area();
    let (header, table, inspector, footer) = layout(area, state.show_details);
    let spinner = SPINNERS[tick % SPINNERS.len()];
    render_header(frame, header, state, now, spinner);
    render_table(frame, table, state, now, spinner);
    if let Some(inspector) = inspector {
        render_inspector(frame, inspector, state, now);
    }
    render_footer(frame, footer, state, spinner);
    if state.show_help {
        render_help(frame, area);
    }
}

fn layout(area: Rect, details: bool) -> (Rect, Rect, Option<Rect>, Rect) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(if area.width < 68 { 3 } else { 2 }),
        Constraint::Min(0),
        Constraint::Length(2),
    ])
    .areas(area);
    if !details {
        return (header, body, None, footer);
    }
    let [table, inspector] = if area.width >= 110 {
        Layout::horizontal([Constraint::Percentage(66), Constraint::Percentage(34)]).areas(body)
    } else {
        Layout::vertical([Constraint::Percentage(64), Constraint::Percentage(36)]).areas(body)
    };
    (header, table, Some(inspector), footer)
}

pub(super) fn page_size(area: Rect, details: bool) -> isize {
    let (_, table, _, _) = layout(area, details);
    table.height.saturating_sub(3).max(1) as isize
}

fn render_header(frame: &mut Frame, area: Rect, state: &TuiState, now: i64, spinner: char) {
    let [brand, tabs] = Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(area);
    frame.render_widget(Paragraph::new(Span::styled(" auth-switch ", ACCENT)), brand);
    let expired = state.expired_count(now);
    let jobs = state.jobs();
    let mut pills = Vec::new();
    if expired > 0 {
        pills.push(Span::styled(
            format!(" EXPIRED: {expired} "),
            Style::new()
                .bg(Color::Red)
                .fg(Color::Black)
                .add_modifier(BOLD),
        ));
    }
    if jobs > 0 {
        if !pills.is_empty() {
            pills.push(Span::raw(" "));
        }
        pills.push(Span::styled(
            format!(" {spinner} {jobs} "),
            Style::new()
                .bg(Color::Cyan)
                .fg(Color::Black)
                .add_modifier(BOLD),
        ));
    }
    if !pills.is_empty() {
        let line = Line::from(pills);
        let width = (line
            .width()
            .min(usize::from(brand.width.saturating_sub(13)))) as u16;
        frame.render_widget(
            Paragraph::new(line),
            Rect::new(
                brand.right().saturating_sub(width),
                brand.y,
                width,
                brand.height,
            ),
        );
    }

    let counts = state.tab_counts();
    let mut lines = vec![Line::default()];
    for tab in TabFilter::ALL {
        let style = if tab == state.tab {
            ACCENT.add_modifier(Modifier::UNDERLINED)
        } else {
            Style::new().fg(Color::Gray)
        };
        let index = tab.index();
        let text = format!(" [{}] {} ({}) ", index + 1, tab.label(), counts[index]);
        let line = lines.last_mut().expect("initial tab line");
        if !line.spans.is_empty() && line.width() + text.len() > usize::from(tabs.width) {
            lines.push(Line::from(Span::styled(text, style)));
        } else {
            line.spans.push(Span::styled(text, style));
        }
    }
    frame.render_widget(Paragraph::new(lines), tabs);
}

fn panel(title: &'static str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(MUTED)
        .title(Span::styled(title, ACCENT))
}

fn render_table(frame: &mut Frame, area: Rect, state: &mut TuiState, now: i64, spinner: char) {
    let visible = state.visible_accounts(now);
    let block = panel(" Accounts ");
    if visible.is_empty() {
        let inner = block.inner(area);
        frame.render_widget(block, area);
        let message = if state.accounts.is_empty() {
            "No accounts registered"
        } else {
            "No accounts match this view"
        };
        let line = Rect::new(
            inner.x,
            inner.y + inner.height.saturating_sub(1) / 2,
            inner.width,
            inner.height.min(1),
        );
        frame.render_widget(Paragraph::new(message).style(MUTED).centered(), line);
        return;
    }

    let width = block.inner(area).width;
    let (provider_width, token_width, plan_width, quota_width, spacing) = match width {
        84.. => (11, 11, 8, 15, 1),
        66.. => (11, 11, 5, 12, 1),
        53.. => (5, 11, 4, 10, 1),
        _ => (4, 8, 4, 7, 0),
    };
    let rows: Vec<_> = visible
        .into_iter()
        .map(|account| {
            let active = state.is_active(account);
            let indicator = if state.row_busy(account) {
                Span::styled(spinner.to_string(), ACCENT)
            } else if active {
                Span::styled("●", Style::new().fg(Color::Green).add_modifier(BOLD))
            } else {
                Span::raw("")
            };
            let provider = if provider_width == 11 {
                match account.provider {
                    ProviderId::Claude => "Claude",
                    ProviderId::Codex => "Codex",
                    ProviderId::Antigravity => "Antigravity",
                }
            } else {
                match account.provider {
                    ProviderId::Claude => "Clau",
                    ProviderId::Codex => "Codx",
                    ProviderId::Antigravity => "Agty",
                }
            };
            let usage = state.usage_map.get(&account.id);
            let credits = usage
                .and_then(|snap| snap.reset_credits_count)
                .map_or("—".into(), |count| count.to_string());
            Row::new([
                Cell::from(indicator),
                Cell::from(provider),
                Cell::from(Span::styled(
                    account_label(account).to_owned(),
                    if active {
                        Style::new().add_modifier(BOLD)
                    } else {
                        Style::new()
                    },
                )),
                Cell::from(token_span(account, state.token_badge(account, now), false)),
                Cell::from(state.plan(account).unwrap_or("—").to_owned()),
                Cell::from(quota_span(
                    usage.and_then(|snap| snap.primary.as_ref()),
                    quota_width,
                    now,
                )),
                Cell::from(quota_span(
                    usage.and_then(|snap| snap.secondary.as_ref()),
                    quota_width,
                    now,
                )),
                Cell::from(credits),
            ])
        })
        .collect();
    let table = Table::new(
        rows,
        [
            Constraint::Length(3),
            Constraint::Length(provider_width),
            Constraint::Min(1),
            Constraint::Length(token_width),
            Constraint::Length(plan_width),
            Constraint::Length(quota_width),
            Constraint::Length(quota_width),
            Constraint::Length(2),
        ],
    )
    .header(
        Row::new([
            "Act", "Provider", "Account", "Token", "Plan", "5h Quota", "7d Quota", "Cr",
        ])
        .style(ACCENT),
    )
    .block(block)
    .column_spacing(spacing)
    .row_highlight_style(Style::new().bg(Color::Indexed(236)));
    frame.render_stateful_widget(table, area, &mut state.table_state);
}

fn token_span(account: &AccountSummary, badge: TokenBadge, detailed: bool) -> Span<'static> {
    let (label, color) = match badge {
        TokenBadge::Disabled => ("DISABLED".into(), Color::DarkGray),
        TokenBadge::Quarantined => ("QUARANTINED".into(), Color::Red),
        TokenBadge::MissingSecret => ("NO SECRET".into(), Color::Red),
        TokenBadge::AuthRejected => ("AUTH ERR".into(), Color::Red),
        TokenBadge::Expired { ago_secs } if detailed => {
            (format!("EXPIRED ({} ago)", duration(ago_secs)), Color::Red)
        }
        TokenBadge::Expired { .. } => ("EXPIRED".into(), Color::Red),
        TokenBadge::ExpiringSoon { in_secs } if detailed => (
            format!("EXPIRING SOON ({} left)", duration(in_secs)),
            Color::Yellow,
        ),
        TokenBadge::ExpiringSoon { in_secs } => {
            (format!("EXP {}", short_duration(in_secs)), Color::Yellow)
        }
        TokenBadge::Valid {
            in_secs: Some(in_secs),
        } if detailed => (format!("OK ({} left)", duration(in_secs)), Color::Green),
        TokenBadge::Valid {
            in_secs: Some(in_secs),
        } => (format!("OK {}", short_duration(in_secs)), Color::Green),
        TokenBadge::Valid { in_secs: None } if detailed => {
            ("OK (expiry unknown)".into(), Color::Green)
        }
        TokenBadge::Valid { in_secs: None } => ("OK".into(), Color::Green),
        TokenBadge::StaticAuth if account.auth_mode == AuthMode::ApiKey => {
            ("API KEY".into(), Color::Cyan)
        }
        TokenBadge::StaticAuth => ("SETUP".into(), Color::Cyan),
    };
    Span::styled(label, Style::new().fg(color).add_modifier(BOLD))
}

fn short_duration(seconds: i64) -> String {
    if seconds >= 86_400 {
        format!("{}d", seconds / 86_400)
    } else if seconds >= 3_600 {
        format!("{}h", seconds / 3_600)
    } else if seconds >= 60 {
        format!("{}m", seconds / 60)
    } else {
        format!("{seconds}s")
    }
}

fn duration(seconds: i64) -> String {
    let days = seconds / 86_400;
    let hours = seconds % 86_400 / 3_600;
    let minutes = seconds % 3_600 / 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {minutes}m")
    } else {
        short_duration(seconds)
    }
}

fn quota_span(window: Option<&QuotaWindow>, width: u16, now: i64) -> Span<'static> {
    let Some(window) = window else {
        return Span::styled("—", MUTED);
    };
    let used = window.used_percent.clamp(0.0, 100.0);
    let color = if used >= 90.0 {
        Color::Red
    } else if used >= 70.0 {
        Color::Yellow
    } else {
        Color::Green
    };
    let stale = window.is_stale(now);
    let style = Style::new().fg(color);
    let percent = format!("{used:.0}%");
    let suffix = if stale && width < 10 {
        "stale".into()
    } else if stale {
        format!("{percent} stale")
    } else {
        percent
    };
    let segments = usize::from(width).saturating_sub(suffix.len() + 1).min(10);
    let text = if segments == 0 {
        suffix
    } else {
        let used_segments = (used * segments as f64 / 100.0).round() as usize;
        format!(
            "{}{} {suffix}",
            "█".repeat(used_segments),
            "░".repeat(segments - used_segments)
        )
    };
    Span::styled(
        text,
        if stale {
            style.add_modifier(Modifier::DIM)
        } else {
            style
        },
    )
}

fn render_inspector(frame: &mut Frame, area: Rect, state: &mut TuiState, now: i64) {
    let block = panel(" Account Inspector ");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let mut lines = Vec::new();
    if let Some(account) = state.selected_account() {
        let field =
            |key, value: String| Line::from(vec![Span::styled(key, MUTED), Span::raw(value)]);
        lines.push(field(
            "Alias  ",
            account.alias.as_deref().unwrap_or("—").to_owned(),
        ));
        lines.push(field(
            "Email  ",
            account.email.as_deref().unwrap_or("—").to_owned(),
        ));
        lines.push(field("ID     ", account.id.clone()));
        lines.push(field(
            "Auth   ",
            format!(
                "{} · {}",
                account.provider.display_name(),
                account.auth_mode
            ),
        ));
        let mut plan = state.plan(account).unwrap_or("—").to_owned();
        if let Some(expiry) = account.plan_expires_at {
            plan.push_str(&format!(" · {}", relative(expiry, now, "expires in ")));
        }
        lines.push(field("Plan   ", plan));
        let badge = state.token_badge(account, now);
        lines.push(Line::from(vec![
            Span::styled("Token  ", MUTED),
            token_span(account, badge, true),
        ]));
        match badge {
            TokenBadge::Expired { .. } | TokenBadge::AuthRejected => {
                lines.push(Line::styled(
                    "Press r to retry quota or capture a fresh login.",
                    MUTED,
                ));
            }
            TokenBadge::MissingSecret => {
                lines.push(Line::styled("Capture or restore a login.", MUTED))
            }
            TokenBadge::Quarantined => {
                if let Some(reason) = &account.quarantined_reason {
                    lines.extend(
                        reason
                            .lines()
                            .map(|line| Line::styled(line.to_owned(), Style::new().fg(Color::Red))),
                    );
                }
            }
            _ => {}
        }
        let usage = state.usage_map.get(&account.id);
        lines.push(Line::default());
        lines.push(Line::styled("Quota", ACCENT));
        for (label, window) in [
            ("5h", usage.and_then(|snap| snap.primary.as_ref())),
            ("7d", usage.and_then(|snap| snap.secondary.as_ref())),
        ] {
            lines.push(quota_line(label, window, now));
        }
        if let Some(updated) = usage.and_then(|snap| snap.updated_at) {
            lines.push(field("Updated  ", relative(updated, now, "in ")));
        }
        if let Some(snapshot) = usage {
            if account.provider == ProviderId::Antigravity && !snapshot.scoped.is_empty() {
                lines.push(Line::default());
                lines.push(Line::styled("Model quotas", ACCENT));
                for window in &snapshot.scoped {
                    lines.push(Line::from(window.label.clone()));
                    lines.push(quota_line("  ", Some(window), now));
                }
            }
            if account.provider == ProviderId::Codex
                && (snapshot.reset_credits_count.is_some() || !snapshot.reset_credits.is_empty())
            {
                lines.push(Line::default());
                let title = snapshot
                    .reset_credits_count
                    .map_or("Reset credits".into(), |count| {
                        format!("Reset credits ({count})")
                    });
                lines.push(Line::styled(title, ACCENT));
                for card in &snapshot.reset_credits {
                    let mut label = format!(
                        "{} · {}",
                        card.title.as_deref().unwrap_or(&card.id),
                        card.status
                    );
                    if let Some(expiry) = card.expires_at {
                        label.push_str(&format!(" · {}", relative(expiry, now, "expires in ")));
                    }
                    lines.push(Line::from(label));
                }
            }
        }
        if let Some(error) = state.last_error.get(&account.id) {
            lines.push(Line::default());
            lines.push(Line::styled(
                "Last refresh error",
                Style::new().fg(Color::Red).add_modifier(BOLD),
            ));
            lines.extend(error.split('\n').map(|line| {
                Line::styled(
                    line.trim_end_matches('\r').to_owned(),
                    Style::new().fg(Color::Red),
                )
            }));
        }
    } else {
        lines.push(Line::styled("Select an account to inspect.", MUTED));
    }
    let max_height = lines
        .len()
        .saturating_sub(usize::from(inner.height))
        .min(u16::MAX as usize) as u16;
    let max_width = lines
        .iter()
        .map(Line::width)
        .max()
        .unwrap_or(0)
        .saturating_sub(usize::from(inner.width))
        .min(u16::MAX as usize) as u16;
    state.details_scroll.0 = state.details_scroll.0.min(max_height);
    state.details_scroll.1 = state.details_scroll.1.min(max_width);
    frame.render_widget(Paragraph::new(lines).scroll(state.details_scroll), inner);
}

fn quota_line(label: &str, window: Option<&QuotaWindow>, now: i64) -> Line<'static> {
    let mut spans = vec![
        Span::styled(format!("{label}  "), MUTED),
        quota_span(window, 21, now),
    ];
    if let Some(reset) = window.and_then(|w| w.resets_at) {
        let label = if reset > now {
            relative(reset, now, "resets in ")
        } else {
            format!("reset {}", relative(reset, now, ""))
        };
        spans.push(Span::styled(format!("  · {label}"), MUTED));
    }
    Line::from(spans)
}

fn relative(time: i64, now: i64, future_prefix: &str) -> String {
    let delta = time.saturating_sub(now);
    match delta {
        0 => "now".into(),
        ..=-1 => format!("{} ago", duration(delta.saturating_neg())),
        _ => format!("{future_prefix}{}", duration(delta)),
    }
}

fn render_footer(frame: &mut Frame, area: Rect, state: &TuiState, spinner: char) {
    let [status, keys] = Layout::vertical([Constraint::Length(1); 2]).areas(area);
    let mut spans = Vec::new();
    if state.jobs() > 0 {
        spans.push(Span::styled(format!(" {spinner} "), ACCENT));
    }
    let color = match state.status.kind {
        StatusKind::Info => Color::Cyan,
        StatusKind::Success => Color::Green,
        StatusKind::Error => Color::LightRed,
    };
    let message = state.status.message.replace(['\r', '\n'], " ");
    spans.push(Span::styled(message, Style::new().fg(color)));
    frame.render_widget(Paragraph::new(Line::from(spans)), status);

    let keys_text = "? Help  Enter Switch  r/R Quota  / Filter  i Info  b Backup  x Credit  q Quit";
    let text = if state.editing_filter {
        format!("/ Filter: {}_", state.filter)
    } else if !state.filter.is_empty() {
        format!("/{}  [Esc] Clear  {keys_text}", state.filter)
    } else {
        keys_text.to_owned()
    };
    let line = Line::styled(text, if state.editing_filter { ACCENT } else { MUTED });
    let scroll = if state.editing_filter {
        line.width()
            .saturating_sub(usize::from(keys.width))
            .min(u16::MAX as usize) as u16
    } else {
        0
    };
    frame.render_widget(Paragraph::new(line).scroll((0, scroll)), keys);
}

fn render_help(frame: &mut Frame, area: Rect) {
    let width = area.width.min(67);
    let height = area.height.min(22);
    let popup = Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    );
    let lines = vec![
        Line::styled("Navigation", ACCENT),
        Line::from(" ↑ ↓ / j k           Move selection"),
        Line::from(" g / Home · G / End  First or last account"),
        Line::from(" PageUp / PageDown   Move by a page"),
        Line::from(" 1–4 / Tab / ⇧Tab    Change provider tab"),
        Line::from(" / · Esc             Filter by text or expired · clear"),
        Line::from(" i · ⇧ arrows        Toggle inspector · scroll"),
        Line::styled("Actions", ACCENT),
        Line::from(" Enter               Switch selected account"),
        Line::from(" r / R               Refresh selected / current tab"),
        Line::from(" b · x               Backup · redeem Codex reset credit"),
        Line::from(" ? / Esc · q         Close help · quit"),
        Line::styled("Token badge legend", ACCENT),
        Line::from(" EXPIRED · EXP ≤15m · OK / unknown expiry"),
        Line::from(" AUTH ERR · NO SECRET · DISABLED · QUARANTINED"),
        Line::from(" API KEY · SETUP"),
        Line::styled("Quota used", ACCENT),
        Line::from(vec![
            Span::styled(" <70% green", Style::new().fg(Color::Green)),
            Span::styled("   70–89% yellow", Style::new().fg(Color::Yellow)),
            Span::styled("   ≥90% red", Style::new().fg(Color::Red)),
            Span::styled("   stale is dimmed", MUTED),
        ]),
    ];
    frame.render_widget(Clear, popup);
    frame.render_widget(Paragraph::new(lines).block(panel(" Help ")), popup);
}
