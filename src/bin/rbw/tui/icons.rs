use rbw::config::TuiIcons;

use super::feed::Kind;
use super::sidebar::View;

// single-codepoint emoji only: a variation selector (VS16) makes terminals
// disagree on the width. Nerd glyphs are Font Awesome (U+F000-U+F2E0), one
// codepoint each. Every glyph carries its trailing separator space.
// (name, emoji, nerd)
pub(super) const ICONS: &[(&str, &str, &str)] = &[
    // main screen
    ("All items", "📦 ", "\u{f1b2} "),
    ("Favorites", "⭐ ", "\u{f005} "),
    ("Login", "🔐 ", "\u{f084} "),
    ("Card", "💳 ", "\u{f09d} "),
    ("Identity", "🆔 ", "\u{f2c2} "),
    ("Secure note", "📄 ", "\u{f0f6} "),
    ("SSH key", "💻 ", "\u{f120} "),
    ("folder", "📁 ", "\u{f07b} "),
    ("No folder", "📂 ", "\u{f07c} "),
    ("reprompt", "🔒 ", "\u{f023} "),
    ("search", "🔍 ", "\u{f002} "),
    ("ok", "✅ ", "\u{f00c} "),
    // bare U+26A0: text presentation, one cell
    ("warn", "⚠ ", "\u{f071} "),
    ("err", "❌ ", "\u{f00d} "),
    // detail labels
    ("Email", "📧 ", "\u{f0e0} "),
    ("Phone", "📞 ", "\u{f095} "),
    ("Address", "🏠 ", "\u{f015} "),
    ("City", "🏠 ", "\u{f015} "),
    ("State", "🏠 ", "\u{f015} "),
    ("Postal code", "🏠 ", "\u{f015} "),
    ("Country", "🏠 ", "\u{f015} "),
    ("Number", "💳 ", "\u{f09d} "),
    ("Security code", "💳 ", "\u{f09d} "),
    ("Brand", "💳 ", "\u{f09d} "),
    ("Expiry month", "💳 ", "\u{f09d} "),
    ("Expiry year", "💳 ", "\u{f09d} "),
    ("Cardholder name", "💳 ", "\u{f09d} "),
    ("Public key", "💻 ", "\u{f120} "),
    ("Private key", "💻 ", "\u{f120} "),
    ("Fingerprint", "💻 ", "\u{f120} "),
    ("Notes", "📝 ", "\u{f249} "),
    ("field", "🔹 ", "\u{f111} "),
    ("custom field", "🧩 ", "\u{f12e} "),
    ("Custom field", "🧩 ", "\u{f12e} "),
    // form and generator labels
    ("Name", "🔖 ", "\u{f02b} "),
    ("Username", "👤 ", "\u{f007} "),
    ("Password", "🔑 ", "\u{f084} "),
    ("TOTP", "🕑 ", "\u{f017} "),
    ("URI", "🌐 ", "\u{f0ac} "),
    ("Match", "🎯 ", "\u{f140} "),
    ("add URI", "➕ ", "\u{f067} "),
    ("add field", "➕ ", "\u{f067} "),
    ("Folder", "📁 ", "\u{f07b} "),
    ("Note", "📝 ", "\u{f249} "),
    ("Field type", "🧩 ", "\u{f12e} "),
    ("Field name", "🔤 ", "\u{f031} "),
    ("Field value", "💬 ", "\u{f075} "),
    ("Mode", "🎲 ", "\u{f074} "),
    ("Length", "📏 ", "\u{f07e} "),
    ("A-Z", "🔠 ", "\u{f15d} "),
    ("a-z", "🔡 ", "\u{f15e} "),
    ("0-9", "🔢 ", "\u{f162} "),
    ("Symbols", "🔣 ", "\u{f292} "),
    ("Avoid ambiguous", "👀 ", "\u{f06e} "),
    ("Words", "📚 ", "\u{f02d} "),
    ("Preview", "🔍 ", "\u{f002} "),
];

/// The glyph and its trailing space; `Some("")` in `None` mode.
pub(super) fn lookup(name: &str, mode: TuiIcons) -> Option<&'static str> {
    let &(_, emoji, nerd) = ICONS.iter().find(|e| e.0 == name)?;
    Some(match mode {
        TuiIcons::Emoji => emoji,
        TuiIcons::Nerd => nerd,
        TuiIcons::None => "",
    })
}

/// `lookup`, or blanks as wide as an icon so values stay aligned.
pub(super) fn icon(name: &str, mode: TuiIcons) -> &'static str {
    lookup(name, mode).unwrap_or(match mode {
        TuiIcons::Emoji => "   ",
        TuiIcons::Nerd => "  ",
        TuiIcons::None => "",
    })
}

pub(super) fn kind_icon(kind: Kind, mode: TuiIcons) -> &'static str {
    icon(
        match kind {
            Kind::Login => "Login",
            Kind::Card => "Card",
            Kind::Identity => "Identity",
            Kind::Note => "Secure note",
            Kind::SshKey => "SSH key",
        },
        mode,
    )
}

// never reads the label: a folder named "Login" is still a folder
#[cfg_attr(not(test), expect(dead_code))]
pub(super) fn view_icon(view: &View, mode: TuiIcons) -> &'static str {
    match view {
        View::All => icon("All items", mode),
        View::Favorites => icon("Favorites", mode),
        View::Kind(k) => kind_icon(*k, mode),
        View::Folder(Some(_)) => icon("folder", mode),
        View::Folder(None) => icon("No folder", mode),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_table_rules() {
        let mut names: Vec<_> = ICONS.iter().map(|e| e.0).collect();
        names.sort_unstable();
        let n = names.len();
        names.dedup();
        assert_eq!(names.len(), n, "duplicate icon name");
        for &(name, emoji, nerd) in ICONS {
            assert!(!emoji.contains('\u{FE0F}'), "{name}");
            assert!(emoji.ends_with(' ') && nerd.ends_with(' '), "{name}");
            let (emoji, nerd) = (emoji.trim_end(), nerd.trim_end());
            assert_eq!(emoji.chars().count(), 1, "{name}");
            assert_eq!(nerd.chars().count(), 1, "{name}");
            let c = u32::from(nerd.chars().next().unwrap());
            assert!((0xF000..=0xF2E0).contains(&c), "{name}");
            assert_eq!(lookup(name, TuiIcons::None), Some(""));
            assert!(icon(name, TuiIcons::Emoji).ends_with(' '));
        }
    }

    #[test]
    fn test_fallback_width() {
        // Span::raw(..).width(): 3, 2, 0
        assert_eq!(icon("no such name", TuiIcons::Emoji), "   ");
        assert_eq!(icon("no such name", TuiIcons::Nerd), "  ");
        assert_eq!(icon("no such name", TuiIcons::None), "");
    }

    #[test]
    fn test_view_icon_ignores_label() {
        let v = View::Folder(Some("Login".into()));
        assert_eq!(
            view_icon(&v, TuiIcons::Emoji),
            icon("folder", TuiIcons::Emoji)
        );
    }
}
