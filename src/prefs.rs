//! User preferences persistence.
//!
//! Saves user preferences (like theme) to ~/.config/ttl/config.toml

use anyhow::Context;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

/// Display mode for column widths
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DisplayMode {
    /// Auto-fit columns to content (default)
    #[default]
    Auto,
    /// Minimal column widths
    Compact,
    /// Generous column widths
    Wide,
}

impl DisplayMode {
    /// Cycle to next display mode
    pub fn next(self) -> Self {
        match self {
            Self::Auto => Self::Compact,
            Self::Compact => Self::Wide,
            Self::Wide => Self::Auto,
        }
    }

    /// Get display label for this mode
    pub fn label(&self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Compact => "compact",
            Self::Wide => "wide",
        }
    }
}

/// User preferences
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prefs {
    /// Selected theme name
    pub theme: Option<String>,
    /// Display mode for column widths (auto/compact/wide)
    pub display_mode: Option<DisplayMode>,
    /// PeeringDB API key for higher rate limits on IX detection
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peeringdb_api_key: Option<String>,
    /// Disable the background check for a newer ttl release. Absent/`None` means
    /// enabled (the default); `true` opts out. Also overridable per-run via
    /// --no-update-check or the DO_NOT_TRACK / TTL_NO_UPDATE_CHECK env vars.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub no_update_check: Option<bool>,
}

impl Prefs {
    /// Get config file path: ~/.config/ttl/config.toml
    pub fn path() -> Option<PathBuf> {
        dirs::config_dir().map(|p| p.join("ttl").join("config.toml"))
    }

    /// Load preferences from disk. Logs a warning on corrupt files instead of
    /// silently resetting.
    pub fn load() -> Self {
        match Self::path() {
            Some(path) => match fs::read_to_string(&path) {
                Ok(s) => match toml::from_str(&s) {
                    Ok(prefs) => prefs,
                    Err(e) => {
                        eprintln!(
                            "Warning: could not parse preferences at {}: {}",
                            path.display(),
                            e
                        );
                        Self::default()
                    }
                },
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Self::default(),
                Err(e) => {
                    eprintln!(
                        "Warning: could not read preferences at {}: {}",
                        path.display(),
                        e
                    );
                    Self::default()
                }
            },
            None => Self::default(),
        }
    }

    /// Save changed preferences atomically (0600 on Unix).
    pub fn save_if_changed(&self, previous: &Self) -> anyhow::Result<()> {
        if let Some(path) = Self::path() {
            self.save_changes_to(previous, &path)?;
        }
        Ok(())
    }

    fn save_changes_to(&self, previous: &Self, path: &Path) -> anyhow::Result<()> {
        if self == previous {
            return Ok(());
        }
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            create_config_dir(parent)
                .with_context(|| format!("Failed to create {}", parent.display()))?;
        }
        let data = toml::to_string_pretty(self)?;
        crate::persistence::atomic_write(
            path,
            true,
            |writer| Ok(writer.write_all(data.as_bytes())?),
        )
    }
}

#[cfg(not(unix))]
use fs::create_dir_all as create_config_dir;

/// On a privileged first save, create missing directories as the owner of
/// the enclosing directory. Chowning a path after mkdir would follow races
/// with other processes that can rename entries there.
#[cfg(unix)]
fn create_config_dir(path: &Path) -> anyhow::Result<()> {
    use std::os::unix::{fs::MetadataExt, process::CommandExt};
    use std::process::Command;

    // SAFETY: these calls only read the process credentials.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    if uid != 0 {
        return Ok(fs::create_dir_all(path)?);
    }

    let path = std::path::absolute(path)?;
    for ancestor in path.ancestors() {
        let owner = match fs::metadata(ancestor) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };
        if ancestor == path || (owner.uid(), owner.gid()) == (uid, gid) {
            break;
        }
        let output = Command::new("mkdir")
            .arg("-p")
            .arg(&path)
            .gid(owner.gid())
            .uid(owner.uid())
            .env_clear()
            // Root-owned system paths only; NixOS keeps mkdir outside /bin.
            .env("PATH", "/bin:/usr/bin:/run/current-system/sw/bin")
            .output()
            .context("Running mkdir as the config directory owner")?;
        anyhow::ensure!(
            output.status.success(),
            "mkdir failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        );
        return Ok(());
    }
    Ok(fs::create_dir_all(path)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unchanged_preferences_preserve_the_config_file() {
        #[cfg(unix)]
        use std::os::unix::fs::MetadataExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let original = "# My dotfile\ntheme = 'nord'\n";
        fs::write(&path, original).unwrap();
        let saved: Prefs = toml::from_str(original).unwrap();
        #[cfg(unix)]
        let inode = fs::metadata(&path).unwrap().ino();

        saved.clone().save_changes_to(&saved, &path).unwrap();

        assert_eq!(fs::read(&path).unwrap(), original.as_bytes());
        #[cfg(unix)]
        assert_eq!(fs::metadata(&path).unwrap().ino(), inode);
    }

    #[test]
    fn unchanged_defaults_skip_first_run_config_creation() {
        let dir = tempfile::tempdir().unwrap();
        let config_dir = dir.path().join("ttl");
        Prefs::default()
            .save_changes_to(&Prefs::default(), &config_dir.join("config.toml"))
            .unwrap();
        assert!(!config_dir.try_exists().unwrap());
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "requires root to create a user-owned config tree"]
    fn private_save_by_root_inherits_the_enclosing_directory_owner() {
        use std::os::unix::fs::{MetadataExt, chown};

        // The child creating the missing directories must be able to traverse
        // the test's parent, including on macOS with a per-user TMPDIR.
        let home = tempfile::tempdir_in("/tmp").unwrap();
        let owner = (65534, 65534);
        chown(home.path(), Some(owner.0), Some(owner.1)).unwrap();
        let prefs = Prefs {
            theme: Some("nord".into()),
            ..Prefs::default()
        };
        for name in ["config.toml", ".config/ttl/config.toml"] {
            let path = home.path().join(name);
            prefs.save_changes_to(&Prefs::default(), &path).unwrap();
            for entry in path.ancestors().take_while(|p| *p != home.path()) {
                let meta = fs::metadata(entry).unwrap();
                assert_eq!((meta.uid(), meta.gid()), owner, "{}", entry.display());
            }
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            assert_eq!(
                toml::from_str::<Prefs>(&fs::read_to_string(path).unwrap()).unwrap(),
                prefs
            );
        }
    }

    #[cfg(unix)]
    #[test]
    #[ignore = "run as an ordinary user with passwordless sudo for fixture ownership"]
    fn non_root_save_replaces_a_foreign_owner_or_group() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        use std::process::Command;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let prefs = Prefs {
            theme: Some("nord".into()),
            ..Prefs::default()
        };
        fs::write(&path, "").unwrap();
        let original = fs::metadata(&path).unwrap();
        assert_ne!(original.uid(), 0, "the save must run unprivileged");
        for (uid, gid) in [(0, 0), (original.uid(), 65534)] {
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            assert!(
                Command::new("sudo")
                    .args(["-n", "chown"])
                    .arg(format!("{uid}:{gid}"))
                    .arg(&path)
                    .status()
                    .unwrap()
                    .success()
            );
            prefs.save_changes_to(&Prefs::default(), &path).unwrap();
            let meta = fs::metadata(&path).unwrap();
            assert_eq!((meta.uid(), meta.gid()), (original.uid(), original.gid()));
            assert_eq!(meta.mode() & 0o777, 0o600);
            assert_eq!(
                toml::from_str::<Prefs>(&fs::read_to_string(&path).unwrap()).unwrap(),
                prefs
            );
        }
    }

    #[test]
    fn save_error_names_the_path_and_the_cause() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("not-a-directory");
        fs::write(&blocker, "").unwrap();
        let path = blocker.join("ttl/config.toml");
        let prefs = Prefs {
            theme: Some("nord".into()),
            ..Prefs::default()
        };
        let error = prefs.save_changes_to(&Prefs::default(), &path).unwrap_err();
        // `{:#}` is how main prints it: the path and the OS reason, not just one.
        let message = format!("{error:#}");
        assert!(message.contains("not-a-directory"), "{message}");
        assert!(message.contains(": "), "{message}");
    }

    #[test]
    fn saving_to_an_isolated_path_roundtrips_and_restricts_existing_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("preferences/config.toml");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, "old value").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let prefs = Prefs {
            theme: Some("nord".into()),
            peeringdb_api_key: Some("test-key".into()),
            ..Prefs::default()
        };
        prefs.save_changes_to(&Prefs::default(), &path).unwrap();
        let loaded: Prefs = toml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(loaded.peeringdb_api_key, prefs.peeringdb_api_key);
        assert_eq!(loaded.theme, prefs.theme);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn test_prefs_default() {
        let prefs = Prefs::default();
        assert!(prefs.theme.is_none());
        assert!(prefs.display_mode.is_none());
        assert!(prefs.peeringdb_api_key.is_none());
        assert!(prefs.no_update_check.is_none());
    }

    #[test]
    fn test_prefs_no_update_check_roundtrip() {
        // Some(true) is persisted; None is omitted (default = enabled).
        let opted_out = Prefs {
            no_update_check: Some(true),
            ..Default::default()
        };
        let toml_str = toml::to_string_pretty(&opted_out).unwrap();
        assert!(toml_str.contains("no_update_check = true"));
        let loaded: Prefs = toml::from_str(&toml_str).unwrap();
        assert_eq!(loaded.no_update_check, Some(true));

        let default = Prefs::default();
        let toml_str = toml::to_string_pretty(&default).unwrap();
        assert!(!toml_str.contains("no_update_check"));
    }

    #[test]
    fn test_prefs_serialization() {
        let prefs = Prefs {
            theme: Some("dracula".to_string()),
            display_mode: Some(DisplayMode::Wide),
            peeringdb_api_key: Some("test_api_key_123".to_string()),
            no_update_check: None,
        };
        let toml_str = toml::to_string_pretty(&prefs).unwrap();
        assert!(toml_str.contains("theme = \"dracula\""));
        assert!(toml_str.contains("display_mode = \"wide\""));
        assert!(toml_str.contains("peeringdb_api_key = \"test_api_key_123\""));

        let loaded: Prefs = toml::from_str(&toml_str).unwrap();
        assert_eq!(loaded.theme, Some("dracula".to_string()));
        assert_eq!(loaded.display_mode, Some(DisplayMode::Wide));
        assert_eq!(
            loaded.peeringdb_api_key,
            Some("test_api_key_123".to_string())
        );
    }

    #[test]
    fn test_prefs_api_key_omitted_when_none() {
        let prefs = Prefs {
            theme: Some("default".to_string()),
            display_mode: None,
            peeringdb_api_key: None,
            no_update_check: None,
        };
        let toml_str = toml::to_string_pretty(&prefs).unwrap();
        // peeringdb_api_key should be omitted when None
        assert!(!toml_str.contains("peeringdb_api_key"));
    }

    #[test]
    fn test_display_mode_cycling() {
        assert_eq!(DisplayMode::Auto.next(), DisplayMode::Compact);
        assert_eq!(DisplayMode::Compact.next(), DisplayMode::Wide);
        assert_eq!(DisplayMode::Wide.next(), DisplayMode::Auto);
    }

    #[test]
    fn test_display_mode_labels() {
        assert_eq!(DisplayMode::Auto.label(), "auto");
        assert_eq!(DisplayMode::Compact.label(), "compact");
        assert_eq!(DisplayMode::Wide.label(), "wide");
    }

    #[test]
    fn test_display_mode_default_is_auto() {
        assert_eq!(DisplayMode::default(), DisplayMode::Auto);
    }

    #[test]
    fn test_display_mode_full_cycle() {
        // Verify cycling returns to start after 3 steps
        let start = DisplayMode::Auto;
        let after_one = start.next();
        let after_two = after_one.next();
        let after_three = after_two.next();
        assert_eq!(after_three, start);
    }

    #[test]
    fn test_display_mode_serialization_all_variants() {
        // Test Auto
        let prefs = Prefs {
            theme: None,
            display_mode: Some(DisplayMode::Auto),
            peeringdb_api_key: None,
            no_update_check: None,
        };
        let toml_str = toml::to_string_pretty(&prefs).unwrap();
        assert!(toml_str.contains("display_mode = \"auto\""));
        let loaded: Prefs = toml::from_str(&toml_str).unwrap();
        assert_eq!(loaded.display_mode, Some(DisplayMode::Auto));

        // Test Compact
        let prefs = Prefs {
            theme: None,
            display_mode: Some(DisplayMode::Compact),
            peeringdb_api_key: None,
            no_update_check: None,
        };
        let toml_str = toml::to_string_pretty(&prefs).unwrap();
        assert!(toml_str.contains("display_mode = \"compact\""));
        let loaded: Prefs = toml::from_str(&toml_str).unwrap();
        assert_eq!(loaded.display_mode, Some(DisplayMode::Compact));

        // Test Wide
        let prefs = Prefs {
            theme: None,
            display_mode: Some(DisplayMode::Wide),
            peeringdb_api_key: None,
            no_update_check: None,
        };
        let toml_str = toml::to_string_pretty(&prefs).unwrap();
        assert!(toml_str.contains("display_mode = \"wide\""));
        let loaded: Prefs = toml::from_str(&toml_str).unwrap();
        assert_eq!(loaded.display_mode, Some(DisplayMode::Wide));
    }

    #[test]
    fn test_display_mode_equality() {
        assert_eq!(DisplayMode::Auto, DisplayMode::Auto);
        assert_eq!(DisplayMode::Compact, DisplayMode::Compact);
        assert_eq!(DisplayMode::Wide, DisplayMode::Wide);
        assert_ne!(DisplayMode::Auto, DisplayMode::Compact);
        assert_ne!(DisplayMode::Auto, DisplayMode::Wide);
        assert_ne!(DisplayMode::Compact, DisplayMode::Wide);
    }

    #[test]
    fn test_display_mode_copy() {
        let mode = DisplayMode::Auto;
        let copied = mode; // Copy
        assert_eq!(mode, copied); // Original still usable (Copy trait)
    }

    #[test]
    fn test_prefs_missing_display_mode_defaults_to_none() {
        // Simulate old config without display_mode field
        let toml_str = r#"
            theme = "default"
        "#;
        let loaded: Prefs = toml::from_str(toml_str).unwrap();
        assert_eq!(loaded.theme, Some("default".to_string()));
        assert!(loaded.display_mode.is_none());
    }
}
