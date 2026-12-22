//! Default on-disk locations shared by `scruple-gui` and the `scruple` CLI.

use std::path::{Path, PathBuf};

use crate::params::Network;

/// File name of the default wallet the CLI uses inside a Flatpak sandbox.
pub const FLATPAK_DEFAULT_WALLET_FILENAME: &str = "wallet.json";

/// The per-user application data directory for `network`, following each platform's
/// conventions: `~/Library/Application Support/Scruple` on macOS, `%APPDATA%\Scruple` on
/// Windows, and `$XDG_DATA_HOME/scruple` (falling back to `~/.local/share/scruple`) elsewhere.
/// Testnet and devnet live in `testnet/` and `devnet/` subfolders. Falls back to `./data`
/// when no home directory is known.
pub fn default_data_dir_from_env(
    network: Network,
    target_os: &str,
    home: Option<&str>,
    xdg_data_home: Option<&str>,
    appdata: Option<&str>,
    userprofile: Option<&str>,
) -> PathBuf {
    let base = match target_os {
        "macos" => home
            .filter(|s| !s.is_empty())
            .map(|h| {
                PathBuf::from(h)
                    .join("Library")
                    .join("Application Support")
                    .join("Scruple")
            })
            .unwrap_or_else(|| PathBuf::from("./data")),
        "windows" => appdata
            .filter(|s| !s.is_empty())
            .map(|d| PathBuf::from(d).join("Scruple"))
            .or_else(|| {
                userprofile.filter(|s| !s.is_empty()).map(|u| {
                    PathBuf::from(u)
                        .join("AppData")
                        .join("Roaming")
                        .join("Scruple")
                })
            })
            .unwrap_or_else(|| PathBuf::from("./data")),
        _ => xdg_data_home
            .filter(|s| s.starts_with('/'))
            .map(PathBuf::from)
            .map(|p| p.join("scruple"))
            .or_else(|| {
                home.filter(|s| !s.is_empty()).map(|h| {
                    PathBuf::from(h)
                        .join(".local")
                        .join("share")
                        .join("scruple")
                })
            })
            .unwrap_or_else(|| PathBuf::from("./data")),
    };

    match network {
        Network::Mainnet => base,
        Network::Testnet => base.join("testnet"),
        Network::Devnet => base.join("devnet"),
    }
}

/// [`default_data_dir_from_env`] for the current process's OS and environment.
pub fn default_data_dir(network: Network) -> PathBuf {
    let home = std::env::var("HOME").ok();
    let xdg = std::env::var("XDG_DATA_HOME").ok();
    let appdata = std::env::var("APPDATA").ok();
    let userprofile = std::env::var("USERPROFILE").ok();
    default_data_dir_from_env(
        network,
        std::env::consts::OS,
        home.as_deref(),
        xdg.as_deref(),
        appdata.as_deref(),
        userprofile.as_deref(),
    )
}

/// The wallet the CLI uses inside a Flatpak sandbox when `--wallet` is omitted: a file in the
/// GUI's `wallets/` folder for `data_dir`, so both apps see the same wallets.
pub fn flatpak_default_wallet(data_dir: &Path) -> PathBuf {
    data_dir
        .join("wallets")
        .join(FLATPAK_DEFAULT_WALLET_FILENAME)
}

/// Whether this process runs inside a Flatpak sandbox. Flatpak mounts `/.flatpak-info` into
/// every sandbox, so this cannot be switched on by an inherited environment variable.
pub fn running_in_flatpak() -> bool {
    Path::new("/.flatpak-info").is_file()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flatpak_wallet_lives_in_gui_wallets_folder() {
        let data_dir = default_data_dir_from_env(
            Network::Testnet,
            "linux",
            Some("/home/alice"),
            Some("/home/alice/.var/app/money.scruple.wallet/data"),
            None,
            None,
        );
        assert_eq!(
            data_dir,
            PathBuf::from("/home/alice/.var/app/money.scruple.wallet/data/scruple/testnet")
        );
        assert_eq!(
            flatpak_default_wallet(&data_dir),
            data_dir.join("wallets").join("wallet.json")
        );
    }
}
