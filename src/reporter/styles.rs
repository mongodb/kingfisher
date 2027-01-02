use std::fmt;

/// Lightweight ANSI style builder replacing `console::Style`.
#[derive(Clone, Copy, Debug, Default)]
pub struct Style {
    bold: bool,
    bright: bool,
    color: Option<u8>,
    enabled: bool,
}

impl Style {
    pub const fn new() -> Self {
        Self { bold: false, bright: false, color: None, enabled: false }
    }

    pub const fn bold(mut self) -> Self {
        self.bold = true;
        self
    }

    pub const fn bright(mut self) -> Self {
        self.bright = true;
        self
    }

    pub const fn white(mut self) -> Self {
        self.color = Some(37);
        self
    }

    pub const fn cyan(mut self) -> Self {
        self.color = Some(36);
        self
    }

    pub const fn blue(mut self) -> Self {
        self.color = Some(34);
        self
    }

    pub const fn yellow(mut self) -> Self {
        self.color = Some(33);
        self
    }

    pub const fn force_styling(mut self, enabled: bool) -> Self {
        self.enabled = enabled;
        self
    }

    pub const fn apply_to<D>(self, val: D) -> StyledObject<D> {
        StyledObject { style: self, val }
    }
}

/// Value paired with an ANSI [`Style`], formatted on [`fmt::Display`].
pub struct StyledObject<D> {
    style: Style,
    val: D,
}

impl<D: fmt::Display> fmt::Display for StyledObject<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if !self.style.enabled || (!self.style.bold && self.style.color.is_none()) {
            return self.val.fmt(f);
        }
        f.write_str("\x1b[")?;
        if self.style.bold {
            f.write_str("1")?;
            if self.style.color.is_some() {
                f.write_str(";")?;
            }
        }
        if let Some(base) = self.style.color {
            let code = if self.style.bright { base + 60 } else { base };
            write!(f, "{code}")?;
        }
        write!(f, "m{}\x1b[0m", self.val)
    }
}

/// Minimal terminal dimensions helper replacing `console::Term`.
pub struct Term;

impl Term {
    pub const fn stdout() -> Self {
        Self
    }

    /// Returns `(rows, cols)` of stdout, defaulting to `(24, 80)`.
    pub fn size(&self) -> (u16, u16) {
        #[cfg(unix)]
        {
            // SAFETY: TIOCGWINSZ writes into a zeroed `libc::winsize` struct.
            let mut ws: libc::winsize = unsafe { std::mem::zeroed() };
            let rc = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut ws) };
            if rc == 0 && ws.ws_col > 0 && ws.ws_row > 0 {
                return (ws.ws_row, ws.ws_col);
            }
        }
        if let Ok(cols) = std::env::var("COLUMNS")
            && let Ok(parsed) = cols.parse::<u16>()
            && parsed > 0
        {
            return (24, parsed);
        }
        (24, 80)
    }
}

#[allow(dead_code)]
pub struct Styles {
    pub style_finding_heading: Style,
    pub style_finding_active_heading: Style,
    pub style_rule: Style,
    pub style_heading: Style,
    pub style_active_creds: Style,
    pub style_match: Style,
    pub style_metadata: Style,
}
impl Styles {
    pub fn new(use_color: bool) -> Self {
        // Trust the `use_color` decision from the caller.
        let styles_enabled = use_color;

        let style_finding_heading = Style::new().bright().white().force_styling(styles_enabled);

        let style_finding_active_heading =
            Style::new().bold().bright().cyan().force_styling(styles_enabled);
        let style_rule = Style::new().bright().bold().blue().force_styling(styles_enabled);
        let style_heading = Style::new().bold().force_styling(styles_enabled);
        let style_match = Style::new().yellow().force_styling(styles_enabled);
        let style_metadata = Style::new().bright().blue().force_styling(styles_enabled);
        let style_active_creds = Style::new().bright().cyan().force_styling(styles_enabled);
        Self {
            style_finding_heading,
            style_finding_active_heading,
            style_rule,
            style_heading,
            style_match,
            style_metadata,
            style_active_creds,
        }
    }
}
