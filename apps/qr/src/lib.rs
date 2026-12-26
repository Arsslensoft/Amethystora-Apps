//! Reading a QR code from the camera, for the apps that need to (the Vault's secret codes, Set up with your phone's Wi-Fi code).
//!
//! Decoding happens in the app, never in a service, since a picture from anywhere is untrusted. A portal will not serve a program it
//! cannot read, and a window is not dumpable, so the camera has a small helper: this program started again, by its own name, with
//! `--portal-camera`. It asks the camera portal, becomes the pipeline that turns the camera's frames into 640x480 greyscale and writes
//! them on its standard output, and is gone when the window drops [`Camera`]. It holds nothing but the pictures it passes on, and
//! nothing is written to a file.

pub mod wifi;

use std::cell::RefCell;
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command, Stdio};
use std::rc::Rc;

use amethystora_ui::{gio, glib};
use gio::prelude::*;
use zeroize::Zeroizing;

pub const CAMERA_WIDTH: usize = 640;
pub const CAMERA_HEIGHT: usize = 480;

/// Every QR code in a greyscale picture, as text
pub fn decode_grey(width: usize, height: usize, grey: &[u8]) -> Vec<Zeroizing<String>> {
    if width == 0 || height == 0 || grey.len() < width * height {
        return Vec::new();
    }
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(width, height, |x, y| grey[y * width + x]);
    prepared.detect_grids().into_iter().filter_map(|grid| grid.decode().ok()).map(|(_, text)| Zeroizing::new(text)).collect()
}

/// This program again, as the helper, by the name its launcher knows it by (`app`, such as `amethystora-vault`)
pub fn helper_command(app: &str, what: &str) -> Option<Command> {
    let program = std::env::current_exe().ok()?;
    let mut command = Command::new(program);
    command.arg0(app).arg(what).stdin(Stdio::null()).stderr(Stdio::null());
    Some(command)
}

/// A frame of the camera, for the window to show
pub struct Frame {
    pub grey: Vec<u8>,
}

/// What the camera's thread hands the window
pub enum Seen {
    Frame(Frame),
    Code(Zeroizing<String>),
    /// The camera stopped, or could not be opened
    Stopped,
}

thread_local! {
    static WATCHING: RefCell<Option<Rc<dyn Fn(Seen)>>> = const { RefCell::new(None) };
}

fn hand_over(seen: Seen) {
    glib::MainContext::default().invoke(move || {
        let watcher = WATCHING.with(|watching| watching.borrow().clone());
        if let Some(watcher) = watcher {
            watcher(seen);
        }
    });
}

/// The camera running: a helper with the portal's descriptor, whose frames a thread reads and looks for codes in. It stops when this is
/// dropped.
pub struct Camera {
    child: Child,
}

impl Drop for Camera {
    fn drop(&mut self) {
        WATCHING.with(|watching| watching.borrow_mut().take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts the camera with the helper command (`helper_command(app, "--portal-camera")`). Five frames a second, each read for a code on the
/// thread, so that the window only ever shows them.
pub fn camera(mut command: Command, on_seen: impl Fn(Seen) + 'static) -> Option<Camera> {
    let mut child = command.stdout(Stdio::piped()).spawn().ok()?;
    let mut stdout = child.stdout.take()?;
    WATCHING.with(|watching| watching.replace(Some(Rc::new(on_seen))));
    std::thread::spawn(move || {
        let mut grey = vec![0u8; CAMERA_WIDTH * CAMERA_HEIGHT];
        loop {
            if stdout.read_exact(&mut grey).is_err() {
                hand_over(Seen::Stopped);
                return;
            }
            let found = decode_grey(CAMERA_WIDTH, CAMERA_HEIGHT, &grey);
            hand_over(Seen::Frame(Frame { grey: grey.clone() }));
            for text in found {
                hand_over(Seen::Code(text));
            }
        }
    });
    Some(Camera { child })
}

// --- The helper ----------------------------------------------------------------------------------------------------------------

pub const PORTAL: &str = "org.freedesktop.portal.Desktop";
pub const PORTAL_PATH: &str = "/org/freedesktop/portal/desktop";

/// Asks a portal for something it answers on a request object of its own, and waits for the answer: what it gave, if the person agreed.
/// `prefix` makes the request's token (`amethystora_vault`), so that two apps' requests never share one.
pub fn portal_request(bus: &gio::DBusConnection, prefix: &str, interface: &str, method: &str, parameters: impl Fn(&str) -> glib::Variant) -> Option<glib::Variant> {
    let token = format!("{prefix}_{}", std::process::id());
    let sender = bus.unique_name()?.trim_start_matches(':').replace('.', "_");
    let path = format!("{PORTAL_PATH}/request/{sender}/{token}");
    let main_loop = glib::MainLoop::new(None, false);
    let answer: Rc<RefCell<Option<glib::Variant>>> = Rc::new(RefCell::new(None));
    let (quit, keep) = (main_loop.clone(), answer.clone());
    let _subscription = bus.subscribe_to_signal(Some(PORTAL), Some("org.freedesktop.portal.Request"), Some("Response"), Some(&path), None, gio::DBusSignalFlags::NONE, move |signal| {
        if signal.parameters.child_value(0).get::<u32>() == Some(0) {
            keep.replace(Some(signal.parameters.child_value(1)));
        }
        quit.quit();
    });
    bus.call_sync(Some(PORTAL), PORTAL_PATH, interface, method, Some(&parameters(&token)), None, gio::DBusCallFlags::NONE, -1, gio::Cancellable::NONE).ok()?;
    main_loop.run();
    answer.take()
}

/// A portal call's options, as the `a{sv}` it takes
pub fn options(entries: &[(&str, glib::Variant)]) -> glib::Variant {
    let dict = glib::VariantDict::new(None);
    for (key, value) in entries {
        dict.insert_value(key, value);
    }
    dict.end()
}

/// `--portal-camera`: asks the camera portal, and becomes the pipeline that writes the frames on standard output. Only returns if it could
/// not start. `prefix` is the request token's.
pub fn camera_helper(prefix: &str) -> Option<()> {
    let bus = gio::bus_get_sync(gio::BusType::Session, gio::Cancellable::NONE).ok()?;
    portal_request(&bus, prefix, "org.freedesktop.portal.Camera", "AccessCamera", |token| glib::Variant::tuple_from_iter([options(&[("handle_token", token.to_variant())])]))?;
    let (_, fds) = bus
        .call_with_unix_fd_list_sync(
            Some(PORTAL),
            PORTAL_PATH,
            "org.freedesktop.portal.Camera",
            "OpenPipeWireRemote",
            Some(&glib::Variant::tuple_from_iter([options(&[])])),
            None,
            gio::DBusCallFlags::NONE,
            -1,
            gio::UnixFDList::NONE,
            gio::Cancellable::NONE,
        )
        .ok()?;
    let fd = fds?.get(0).ok()?;
    use std::os::fd::IntoRawFd;
    let fd = fd.into_raw_fd();
    // SAFETY: a descriptor this process owns, kept open across the exec that follows
    unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
    let caps = format!("video/x-raw,format=GRAY8,width={CAMERA_WIDTH},height={CAMERA_HEIGHT},framerate=5/1");
    // Only returns if it could not start
    let _ = Command::new("/usr/bin/gst-launch-1.0")
        .args(["-q", "pipewiresrc", &format!("fd={fd}"), "!", "videoconvert", "!", "videoscale", "!", "videorate", "!", &caps, "!", "fdsink", "fd=1"])
        .exec();
    None
}

/// The helper of an app that has only the camera: `--portal-camera` runs it and the program ends. Anything else: not the helper.
pub fn helper(prefix: &str) -> Option<glib::ExitCode> {
    match std::env::args().nth(1).as_deref() {
        Some("--portal-camera") => Some(match camera_helper(prefix) {
            Some(()) => glib::ExitCode::SUCCESS,
            None => glib::ExitCode::FAILURE,
        }),
        _ => None,
    }
}
