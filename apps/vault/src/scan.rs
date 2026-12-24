//! Reading a QR code: from a picture file, from the screen through GNOME's screenshot portal, or from the camera through its portal.
//! Decoding happens here and never in the service, since a picture from anywhere is untrusted; a picture is read through GdkPixbuf's
//! glycin sandbox, and what comes out goes to the service as text, which parses it strictly.
//!
//! A portal will not serve a program it cannot read, and the window is not dumpable. So the window has a small helper, itself started
//! with `--portal-screenshot`, `--portal-camera`, `--portal-open` or `--portal-save` (every file dialog: GTK's asks the same portal), which asks the portal and is gone: it holds no secret but the picture it passes on.
//! A screenshot's file is deleted as soon as it has been read, so that the picture stays in memory only.

use std::process::{Command, Stdio};

use amethystora_ui::{gdk, gio, glib};
use gio::prelude::*;
use zeroize::Zeroizing;

/// A picture from anywhere is refused rather than read past this
const MAX_FILE: u64 = 32 * 1024 * 1024;
const MAX_PIXELS: usize = 64_000_000;

pub use amethystora_qr::{decode_grey, Camera, Seen, CAMERA_HEIGHT, CAMERA_WIDTH};

fn decode_pixbuf(pixbuf: &gdk::gdk_pixbuf::Pixbuf) -> Vec<Zeroizing<String>> {
    let (width, height, stride, channels) = (pixbuf.width() as usize, pixbuf.height() as usize, pixbuf.rowstride() as usize, pixbuf.n_channels() as usize);
    if width.saturating_mul(height) > MAX_PIXELS || channels < 3 {
        return Vec::new();
    }
    let bytes = pixbuf.read_pixel_bytes();
    let mut grey = Zeroizing::new(vec![0u8; width * height]);
    for y in 0..height {
        for x in 0..width {
            let at = y * stride + x * channels;
            let Some(pixel) = bytes.get(at..at + 3) else { continue };
            // Over white, for a picture with a transparent ground
            let alpha = if channels == 4 { u32::from(bytes.get(at + 3).copied().unwrap_or(255)) } else { 255 };
            let luma = (u32::from(pixel[0]) * 299 + u32::from(pixel[1]) * 587 + u32::from(pixel[2]) * 114) / 1000;
            grey[y * width + x] = ((luma * alpha + 255 * (255 - alpha)) / 255) as u8;
        }
    }
    decode_grey(width, height, &grey)
}

/// Blocks: the codes in a file
fn decode_file(path: &std::path::Path) -> Result<Vec<Zeroizing<String>>, ()> {
    let size = std::fs::metadata(path).map_err(|_| ())?.len();
    if size > MAX_FILE {
        return Err(());
    }
    // The size is read from the header first: a small file may claim a picture far too large to hold
    let (_, width, height) = gdk::gdk_pixbuf::Pixbuf::file_info(path).ok_or(())?;
    if (width.max(0) as usize).saturating_mul(height.max(0) as usize) > MAX_PIXELS {
        return Err(());
    }
    let pixbuf = gdk::gdk_pixbuf::Pixbuf::from_file(path).map_err(|_| ())?;
    Ok(decode_pixbuf(&pixbuf))
}

/// The codes in a picture file, off the window's thread. `Err` is a file that is not a picture, or too large.
pub async fn picture(path: std::path::PathBuf) -> Result<Vec<Zeroizing<String>>, ()> {
    gio::spawn_blocking(move || decode_file(&path)).await.unwrap_or(Err(()))
}

/// This program again, as the helper. By the name the launcher knows it by.
fn helper_command(what: &str) -> Option<Command> {
    amethystora_qr::helper_command("amethystora-vault", what)
}

/// Blocks: a screenshot the person chose, through the portal, its codes, and its file deleted
fn screen_now() -> Result<Vec<Zeroizing<String>>, ()> {
    let mut command = helper_command("--portal-screenshot").ok_or(())?;
    let output = command.stdout(Stdio::piped()).output().map_err(|_| ())?;
    if !output.status.success() {
        return Err(());
    }
    let uri = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let file = gio::File::for_uri(&uri);
    let path = file.path().ok_or(())?;
    let codes = decode_file(&path);
    // What the portal wrote holds whatever was on the screen, and the person asked only for the code
    let _ = std::fs::remove_file(&path);
    codes
}

/// The codes on the screen, off the window's thread
pub async fn screen() -> Result<Vec<Zeroizing<String>>, ()> {
    gio::spawn_blocking(screen_now).await.unwrap_or(Err(()))
}

/// Starts the camera. Five frames a second, each read for a code on a thread, so that the window only ever shows them.
pub fn camera(on_seen: impl Fn(Seen) + 'static) -> Option<Camera> {
    amethystora_qr::camera(helper_command("--portal-camera")?, on_seen)
}

// --- The helper --------------------------------------------------------------------------------------------------------------

/// `--portal-screenshot` prints the file's address, and `--portal-camera` becomes the camera's pipeline, its frames on standard output.
/// Anything else: not the helper.
pub fn helper() -> Option<glib::ExitCode> {
    match std::env::args().nth(1).as_deref() {
        Some("--portal-screenshot") => Some(run_helper(screenshot_helper)),
        Some("--portal-camera") => Some(run_helper(camera_helper)),
        Some("--portal-open") => Some(run_helper(|| file_helper(false))),
        Some("--portal-save") => Some(run_helper(|| file_helper(true))),
        Some("--open-uri") => Some(run_helper(uri_helper)),
        _ => None,
    }
}

fn run_helper(helper: fn() -> Option<()>) -> glib::ExitCode {
    match helper() {
        Some(()) => glib::ExitCode::SUCCESS,
        None => glib::ExitCode::FAILURE,
    }
}

/// Asks a portal for something it answers on a request object of its own, and waits for the answer: what it gave, if the person agreed
fn portal_request(bus: &gio::DBusConnection, interface: &str, method: &str, parameters: impl Fn(&str) -> glib::Variant) -> Option<glib::Variant> {
    amethystora_qr::portal_request(bus, "amethystora_vault", interface, method, parameters)
}

use amethystora_qr::options;

fn screenshot_helper() -> Option<()> {
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).ok()?;
    let results = portal_request(&bus, "org.freedesktop.portal.Screenshot", "Screenshot", |token| {
        glib::Variant::tuple_from_iter(["".to_variant(), options(&[("handle_token", token.to_variant()), ("interactive", true.to_variant())])])
    })?;
    let uri = glib::VariantDict::new(Some(&results)).lookup::<String>("uri").ok()??;
    println!("{uri}");
    Some(())
}

/// A file to open, or where to save one, through the portal, which will not serve the window either: the helper asks, with the
/// dialog's title and the name to save as on its standard input, and prints the file's address
pub async fn choose_file(title: &str, save_as: Option<&str>) -> Option<std::path::PathBuf> {
    let title = title.replace(['\n', '\r'], " ");
    let name = save_as.map(|name| name.replace(['\n', '\r', '/'], " "));
    gio::spawn_blocking(move || {
        use std::io::Write;
        let mut command = helper_command(if name.is_some() { "--portal-save" } else { "--portal-open" })?;
        let mut child = command.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().ok()?;
        {
            let mut input = child.stdin.take()?;
            writeln!(input, "{title}").ok()?;
            if let Some(name) = &name {
                writeln!(input, "{name}").ok()?;
            }
        }
        let output = child.wait_with_output().ok()?;
        if !output.status.success() {
            return None;
        }
        gio::File::for_uri(String::from_utf8_lossy(&output.stdout).trim()).path()
    })
    .await
    .ok()
    .flatten()
}

/// A web page in the person's browser. GTK's launcher asks the portal, which will not serve the window: the helper opens it, an
/// https address only, read from its standard input
pub fn open_uri(uri: &str) {
    use std::io::Write;
    let uri = uri.to_string();
    gio::spawn_blocking(move || {
        let mut child = helper_command("--open-uri")?.stdin(Stdio::piped()).spawn().ok()?;
        writeln!(child.stdin.take()?, "{uri}").ok()?;
        child.wait().ok()
    });
}

fn uri_helper() -> Option<()> {
    let uri = std::io::stdin().lines().next()?.ok()?;
    if !uri.starts_with("https://") || uri.chars().any(char::is_control) {
        return None;
    }
    gio::AppInfo::launch_default_for_uri(&uri, gio::AppLaunchContext::NONE).ok()
}

fn file_helper(save: bool) -> Option<()> {
    let mut lines = std::io::stdin().lines();
    let title = lines.next()?.ok()?;
    let name = if save { Some(lines.next()?.ok()?) } else { None };
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).ok()?;
    let results = portal_request(&bus, "org.freedesktop.portal.FileChooser", if save { "SaveFile" } else { "OpenFile" }, |token| {
        let mut entries = vec![("handle_token", token.to_variant()), ("modal", true.to_variant())];
        if let Some(name) = &name {
            entries.push(("current_name", name.to_variant()));
        }
        glib::Variant::tuple_from_iter(["".to_variant(), title.to_variant(), options(&entries)])
    })?;
    let uris = glib::VariantDict::new(Some(&results)).lookup::<Vec<String>>("uris").ok()??;
    println!("{}", uris.first()?);
    Some(())
}

fn camera_helper() -> Option<()> {
    amethystora_qr::camera_helper("amethystora_vault")
}
