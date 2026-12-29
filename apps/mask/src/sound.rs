//! The app's own sound server. The computer's one tells every client the account, the hostname, a machine id, the devices with
//! their serial numbers and the other apps, and loads modules for whoever asks. So the app gets a PipeWire of its own, on the
//! masked computer, with one output (and one microphone, when it is given) that carries sound to the computer's server and
//! nothing else back. Only that private server is given the computer's socket.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::identity::{self, Identity};
use crate::plan::{HOSTNAME, passwd};

/// The output's name inside, which is the same on every masked computer
const OUTPUT: &str = "sound";
const PACTL: &str = "/usr/bin/pactl";
/// PipeWire and WirePlumber answer after a third of a second
const PATIENCE: Duration = Duration::from_secs(10);

/// WirePlumber without devices, D-Bus or anything kept: it only connects the app's streams to the output
const POLICY: &str = "wireplumber.profiles = { mask = { \
inherits = [ policy, mixin.stateless, mixin.systemwide-session ] \
support.dbus = disabled support.system-dbus = disabled } }\n";

/// Under the launch's folder: what the app is given, with the socket `native` in it and nothing else
pub fn served(scratch: &Path) -> PathBuf {
    scratch.join("sound")
}

/// PipeWire's configuration. A tunnel's delay is 50 ms: with the usual 200, the last tenth of a second of a sound is lost
pub fn config(microphone: bool) -> String {
    let tunnel = |mode: &str, name: &str, said: &str| {
        format!(
            " {{ name = libpipewire-module-pulse-tunnel args = {{ tunnel.mode = {mode} pulse.server.address = \"unix:/real/native\" \
pulse.latency = 50 reconnect.interval.ms = 1000 stream.props = {{ node.name = {name} node.description = \"{said}\" }} }} }}\n"
        )
    };
    let modules: String = [
        "protocol-native",
        "metadata",
        "spa-node-factory",
        "client-node",
        "access",
        "adapter",
        "link-factory",
        "protocol-pulse",
    ]
    .iter()
    .map(|name| format!(" {{ name = libpipewire-module-{name} }}\n"))
    .collect();
    let microphone = if microphone {
        tunnel("source", "microphone", "Microphone")
    } else {
        String::new()
    };
    format!(
        "context.properties = {{ core.daemon = true core.name = pipewire-0 support.dbus = false }}
context.spa-libs = {{
 audio.convert.* = audioconvert/libspa-audioconvert
 audio.adapt = audioconvert/libspa-audioconvert
 support.* = support/libspa-support
}}
context.modules = [
{modules}{}{microphone}]
context.objects = [
 {{ factory = spa-node-factory args = {{ factory.name = support.node.driver node.name = Dummy-Driver node.group = pipewire.dummy priority.driver = 200 }} }}
]
context.exec = [ {{ path = \"/usr/bin/wireplumber\" args = \"-p mask\" }} ]
pulse.properties = {{ server.address = [ \"unix:/app/native\" ] pulse.allow-module-loading = false }}
pulse.cmd = [ ]
",
        tunnel("sink", OUTPUT, "Sound"),
    )
}

/// bubblewrap's arguments for the server. `real` is the folder of the computer's socket: the socket itself is another one after
/// that server started again
pub fn server(scratch: &Path, real: &Path) -> Vec<OsString> {
    let made = scratch.join("sound-made");
    let mut args: Vec<OsString> = [
        "--unshare-all",
        "--uid",
        "1000",
        "--gid",
        "1000",
        "--hostname",
        HOSTNAME,
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--ro-bind",
        "/usr",
        "/usr",
        "--symlink",
        "usr/lib64",
        "/lib64",
        "--symlink",
        "usr/lib",
        "/lib",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--perms",
        "0700",
        "--dir",
        "/run/own",
    ]
    .map(OsString::from)
    .into();
    let mut bind = |how: &str, from: PathBuf, to: &str| {
        args.extend([how.into(), from.into_os_string(), to.into()]);
    };
    for (name, to) in FILES {
        bind("--ro-bind", made.join(name), to);
    }
    bind("--bind", served(scratch), "/app");
    bind("--ro-bind", real.into(), "/real");
    args.extend(
        [
            "--clearenv",
            "--setenv",
            "PATH",
            "/usr/bin",
            "--setenv",
            "HOME",
            "/tmp",
            "--setenv",
            "XDG_RUNTIME_DIR",
            "/run/own",
            "--",
            "/usr/bin/pipewire",
            "-c",
            "/etc/sound.conf",
        ]
        .map(OsString::from),
    );
    args
}

const FILES: [(&str, &str); 4] = [
    ("sound.conf", "/etc/sound.conf"),
    (
        "policy.conf",
        "/etc/wireplumber/wireplumber.conf.d/mask.conf",
    ),
    ("machine-id", "/etc/machine-id"),
    ("passwd", "/etc/passwd"),
];

/// The two folders of the launch's, and the server's files in the one the app does not get
pub fn prepare(scratch: &Path, identity: &Identity, microphone: bool) -> std::io::Result<()> {
    let made = scratch.join("sound-made");
    identity::private(&made)?;
    identity::private(&served(scratch))?;
    let texts = [
        config(microphone),
        POLICY.into(),
        format!("{}\n", identity.machine_id),
        passwd(),
    ];
    for ((name, _), text) in FILES.iter().zip(texts) {
        fs::write(made.join(name), text)?;
    }
    Ok(())
}

/// Waits until the server has its output: an app that asks earlier is told that there is none. `lives` says whether it still runs
pub fn ready(scratch: &Path, mut lives: impl FnMut() -> bool) -> bool {
    let server = format!("unix:{}/native", served(scratch).display());
    let started = Instant::now();
    while started.elapsed() < PATIENCE && lives() {
        let said = Command::new(PACTL)
            .arg("get-default-sink")
            .env("PULSE_SERVER", &server)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output();
        if said.is_ok_and(|said| said.stdout.trim_ascii() == OUTPUT.as_bytes()) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_app_is_given_one_output_and_a_microphone_only_when_asked() {
        let quiet = config(false);
        assert_eq!(quiet.matches("pulse-tunnel").count(), 1);
        assert!(quiet.contains("tunnel.mode = sink") && !quiet.contains("tunnel.mode = source"));
        let both = config(true);
        assert!(both.contains("tunnel.mode = sink") && both.contains("tunnel.mode = source"));
        for text in [quiet, both] {
            assert!(text.contains("pulse.allow-module-loading = false"));
            // The sound's end is lost without it
            assert_eq!(
                text.matches("pulse.latency = 50").count(),
                text.matches("pulse-tunnel").count()
            );
            assert_eq!(text.matches('{').count(), text.matches('}').count());
        }
    }

    #[test]
    fn the_server_is_on_the_masked_computer() {
        let args: Vec<String> = server(Path::new("/r/m"), Path::new("/run/user/1000/pulse"))
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect();
        let has = |words: &[&str]| args.windows(words.len()).any(|some| some == words);
        assert!(has(&["--hostname", HOSTNAME]) && has(&["--cap-drop", "ALL"]));
        assert!(args.contains(&"--unshare-all".into()) && args.contains(&"--clearenv".into()));
        assert!(has(&["--ro-bind", "/r/m/sound-made/passwd", "/etc/passwd"]));
        assert!(has(&[
            "--ro-bind",
            "/r/m/sound-made/machine-id",
            "/etc/machine-id"
        ]));
        // The computer's socket is this server's, and the app's folder holds none of its files
        assert!(has(&["--ro-bind", "/run/user/1000/pulse", "/real"]));
        assert!(has(&["--bind", "/r/m/sound", "/app"]));
        assert!(
            !args
                .iter()
                .any(|arg| arg == "/etc" || arg == "/home" || arg == "/")
        );
    }
}
