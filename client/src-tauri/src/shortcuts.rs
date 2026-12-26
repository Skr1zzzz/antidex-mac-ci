//! User-initiated shortcut management. Never write shared Windows shortcuts.
#[cfg(any(windows, test))]
use crate::links::{LAUNCH_ARG, PROFILE_ARG};
#[cfg(windows)]
mod shell;
#[cfg(windows)]
mod store;
#[cfg(windows)]
pub use store::*;

#[cfg(any(windows, test))]
/// The shortcut's file name: `<program> (Antidex).lnk`, without the characters Windows refuses in file names.
pub fn file_name(program: &str) -> String {
    let clean: String = program.chars()
        .filter(|c| !c.is_control() && !"<>:\"/\\|?*".contains(*c))
        .collect();
    let clean: String = clean.split_whitespace().collect::<Vec<_>>().join(" ").chars().take(80).collect();
    let name = if clean.is_empty() { "Программа".to_string() } else { clean };
    format!("{name} (Antidex).lnk")
}

/// The shortcut's arguments: the card and the profile, each in quotes. Values with quotes or control characters are
/// refused (a card id is a known program's id or an `app:` path, neither has them).
#[cfg(any(windows, test))]
pub fn arguments(card: &str, profile: &str) -> Result<String, String> {
    let plain = |value: &str| !value.is_empty() && !value.chars().any(|c| c == '"' || c.is_control());
    if !plain(card) || !crate::links::valid_profile_id(profile) {
        return Err("Не удалось собрать ярлык: неверная программа или профиль.".into());
    }
    Ok(format!("{LAUNCH_ARG} \"{card}\" {PROFILE_ARG} \"{profile}\""))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_name_is_the_program_and_antidex() {
        assert_eq!(file_name("Antigravity"), "Antigravity (Antidex).lnk");
        assert_eq!(file_name("Claude Code: GPT/Sol?"), "Claude Code GPTSol (Antidex).lnk");
        assert_eq!(file_name("  Двойной   пробел "), "Двойной пробел (Antidex).lnk");
        assert_eq!(file_name(":*?"), "Программа (Antidex).lnk");
        assert_eq!(file_name(&"Я".repeat(200)).chars().count(), 80 + " (Antidex).lnk".chars().count());
    }

    #[test]
    fn the_arguments_name_the_card_and_the_profile() {
        assert_eq!(arguments("antigravity", "5f1c-2a").unwrap(), r#"--launch "antigravity" --profile "5f1c-2a""#);
        assert_eq!(arguments("app:c:\\progs\\x.exe", "p1").unwrap(), r#"--launch "app:c:\progs\x.exe" --profile "p1""#);
        assert!(arguments("a\"b", "p1").is_err(), "a quote would break the argument list");
        assert!(arguments("", "p1").is_err());
        assert!(arguments("cursor", "../p").is_err());
        assert!(arguments("cursor", "").is_err());
    }
}
