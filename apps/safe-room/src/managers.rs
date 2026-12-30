//! The password managers the room knows, by name alone: no logo, and no address but the one checked here (last on 2026-12-29). A program
//! names one by its id, never by an address, so nothing can open the room at a page of its own.

use amethystora_ui::t;

pub struct Manager {
    pub id: &'static str,
    pub name: &'static str,
    pub address: &'static str,
}

pub const MANAGERS: &[Manager] = &[
    Manager { id: "nordpass", name: "NordPass", address: "https://app.nordpass.com/" },
    Manager { id: "bitwarden", name: "Bitwarden", address: "https://vault.bitwarden.com/" },
    Manager { id: "bitwarden-eu", name: "Bitwarden (EU)", address: "https://vault.bitwarden.eu/" },
    Manager { id: "dashlane", name: "Dashlane", address: "https://app.dashlane.com/" },
    Manager { id: "google", name: "Google Password Manager", address: "https://passwords.google.com/" },
    Manager { id: "keeper", name: "Keeper", address: "https://keepersecurity.com/vault/" },
    Manager { id: "lastpass", name: "LastPass", address: "https://lastpass.com/" },
    Manager { id: "proton", name: "Proton Pass", address: "https://pass.proton.me/" },
    Manager { id: "roboform", name: "RoboForm", address: "https://online.roboform.com/" },
];

pub fn of(id: &str) -> Option<&'static Manager> {
    MANAGERS.iter().find(|manager| manager.id == id)
}

/// What to do in the browser, a step a line
pub fn steps(manager: Option<&Manager>) -> Vec<String> {
    match manager {
        Some(manager) if manager.id == "nordpass" => vec![
            t!("Sign in to {name} in the browser beside this.", name = manager.name),
            t!("Open its settings, then Export Items."),
            t!("Type your Master Password if it asks. The file shows up below."),
        ],
        Some(manager) => vec![
            t!("Sign in to {name} in the browser beside this.", name = manager.name),
            t!("Look for Export in its settings or tools, and choose CSV."),
            t!("The file shows up below when it is saved."),
        ],
        None => vec![
            t!("Use the browser beside this for whatever nobody else should read."),
            t!("Files you save in it show up below."),
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_manager_has_an_id_the_service_takes_and_a_safe_address() {
        for manager in MANAGERS {
            assert!(amethystora_safe_room_service::wire::valid_manager(manager.id), "{}", manager.id);
            assert!(manager.address.starts_with("https://") && manager.address.ends_with('/') && !manager.address.contains(['"', '\'', '<', '|', ' ']), "{}", manager.address);
            assert_eq!(MANAGERS.iter().filter(|other| other.id == manager.id).count(), 1);
        }
    }
}
