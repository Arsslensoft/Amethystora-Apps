//! `add`, `remove`, `list`: the registry, and a new certificate from the Vault when a name is one the old one does not hold.

use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::names::{self, Cert};
use crate::text::{tr, trf};
use crate::vault;

const SOCKET_UNIT: &str = "amethystora-dev-names.socket";
const PROXY_SERVICE: &str = "amethystora-dev-names-proxy.service";

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn hosts(registry: &[(String, u16)]) -> Vec<String> {
    registry.iter().map(|(name, _)| names::full(name)).collect()
}

/// Whether port 443 is forwarded to this account's proxy
fn on() -> bool {
    Command::new("/usr/bin/systemctl")
        .args(["is-enabled", "--quiet", SOCKET_UNIT])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

pub fn add(name: &str, port: &str) -> Result<(), String> {
    let folder = names::folder();
    let short = names::short(name)
        .ok_or_else(|| tr("A name is letters, digits and hyphens, as in shop or api.shop."))?;
    let port = names::port(port)
        .ok_or_else(|| tr("The port is a number from 1 to 65535, and not 443."))?;
    let mut registry = names::load(&folder);
    let full = registry.len() >= names::MOST_NAMES;
    match registry.iter_mut().find(|(held, _)| *held == short) {
        Some(entry) => entry.1 = port,
        None if full => {
            return Err(tr(
                "That is as many names as one certificate holds. Remove one first: ame dev name remove NAME",
            ));
        }
        None => registry.push((short.clone(), port)),
    }
    names::save(&folder, &registry).map_err(|error| error.to_string())?;
    let held = names::load_cert(&folder);
    if !held
        .as_ref()
        .is_some_and(|cert| cert.covers(&registry, now()))
    {
        println!(
            "{}",
            tr("The Vault makes a certificate for your names. It asks you first.")
        );
        let cert: Cert = vault::issue(
            Path::new(amethystora_vault_client::SOCKET),
            &hosts(&registry),
        )
        .map_err(|why| {
            format!(
                "{}\n{}",
                vault::said(why),
                tr("The name is kept: run the same command again when the vault is open.")
            )
        })?;
        names::save_cert(&folder, &cert).map_err(|error| error.to_string())?;
        // The running proxy still holds the old certificate
        let _ = Command::new("/usr/bin/systemctl")
            .args(["--user", "try-restart", PROXY_SERVICE])
            .status();
        if let Some(old) = held {
            println!(
                "{}",
                trf(
                    "The earlier certificate stays in the vault. Remove it with: ame vault cert remove {id}",
                    &[("id", &old.id)]
                )
            );
        }
    }
    let url = format!("https://{}/", names::full(&short));
    println!(
        "{}",
        trf(
            "{url} now leads to port {port}.",
            &[("url", &url), ("port", &port.to_string())]
        )
    );
    if !on() {
        println!(
            "{}",
            tr("Turn the names on once, as an administrator: ame dev names on")
        );
    }
    println!(
        "{}",
        tr("For your browser to trust it, once: ame vault tls trust browsers on")
    );
    Ok(())
}

pub fn remove(name: &str) -> Result<(), String> {
    let folder = names::folder();
    let short = names::short(name).ok_or_else(|| tr("No such name is registered."))?;
    let mut registry = names::load(&folder);
    let before = registry.len();
    registry.retain(|(held, _)| *held != short);
    if registry.len() == before {
        return Err(tr("No such name is registered."));
    }
    names::save(&folder, &registry).map_err(|error| error.to_string())?;
    println!(
        "{}",
        trf(
            "https://{name} is not served any more.",
            &[("name", &names::full(&short))]
        )
    );
    Ok(())
}

/// The same for a program (the agent's state): the names with their ports, and whether they answer on port 443
pub fn list_json() -> Result<(), String> {
    let names: Vec<serde_json::Value> = names::load(&names::folder())
        .iter()
        .map(|(name, port)| serde_json::json!({"name": name, "port": port}))
        .collect();
    println!("{}", serde_json::json!({"on": on(), "names": names}));
    Ok(())
}

pub fn list() -> Result<(), String> {
    let registry = names::load(&names::folder());
    if registry.is_empty() {
        println!(
            "{}",
            tr("No names yet. Add one with: ame dev name shop 5174")
        );
    }
    for (name, port) in &registry {
        println!("https://{}\t{port}", names::full(name));
    }
    println!(
        "{}",
        if on() {
            tr("Names are on.")
        } else {
            tr("Names are off. Turn them on with: ame dev names on")
        }
    );
    Ok(())
}
