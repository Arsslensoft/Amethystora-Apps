//! What the graphics card's libraries read, and nothing beside it. The card's folder in /sys holds the screens' EDIDs, the
//! board's address and, for some cards, a serial, so the few files libdrm asks for are made anew and the rest is not there.

use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};

use crate::plan::GpuFile;

/// The card's own numbers: which model it is, the same on every one of them
const ATTRIBUTES: [&str; 7] = [
    "vendor",
    "device",
    "subsystem_vendor",
    "subsystem_device",
    "revision",
    "class",
    "uevent",
];
/// NVIDIA's driver has devices of its own, and reads two files of /proc
const NVIDIA: [&str; 5] = [
    "/dev/nvidia0",
    "/dev/nvidiactl",
    "/dev/nvidia-modeset",
    "/dev/nvidia-uvm",
    "/dev/nvidia-uvm-tools",
];
const NVIDIA_FILES: [&str; 2] = ["/proc/driver/nvidia/params", "/proc/driver/nvidia/version"];

pub fn files() -> Vec<GpuFile> {
    let mut found = Vec::new();
    let mut nodes: Vec<PathBuf> = fs::read_dir("/dev/dri")
        .into_iter()
        .flatten()
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .is_some_and(|name| name.to_string_lossy().starts_with("renderD"))
        })
        .collect();
    nodes.sort();
    for (at, node) in nodes.iter().enumerate() {
        card(node, at, &mut found);
    }
    if Path::new(NVIDIA[0]).exists() {
        let is_device =
            |path: &Path| fs::metadata(path).is_ok_and(|meta| meta.file_type().is_char_device());
        found.extend(
            NVIDIA
                .iter()
                .map(PathBuf::from)
                .filter(|path| is_device(path))
                .map(GpuFile::Device),
        );
        for path in NVIDIA_FILES {
            if let Ok(bytes) = fs::read(path) {
                found.push(GpuFile::File(path.into(), bytes));
            }
        }
    }
    found
}

/// A render node, which draws and can neither set a screen's mode nor see one, with its files at a made-up place
fn card(node: &Path, at: usize, found: &mut Vec<GpuFile>) {
    let (Ok(meta), Some(name)) = (fs::metadata(node), node.file_name()) else {
        return;
    };
    let number = format!("{}:{}", libc::major(meta.rdev()), libc::minor(meta.rdev()));
    let real = Path::new("/sys/dev/char").join(&number).join("device");
    let made = PathBuf::from(format!("/sys/devices/gpu{at}"));
    found.push(GpuFile::Device(node.into()));
    for attribute in ATTRIBUTES {
        if let Ok(bytes) = fs::read(real.join(attribute)) {
            found.push(GpuFile::File(made.join(attribute), bytes));
        }
    }
    if let Some(bus) = fs::canonicalize(real.join("subsystem"))
        .ok()
        .and_then(|bus| bus.file_name().map(PathBuf::from))
    {
        found.push(GpuFile::Link(
            made.join("subsystem"),
            Path::new("/sys/bus").join(bus),
        ));
    }
    let drm = made.join("drm").join(name);
    found.push(GpuFile::File(drm.join("dev"), format!("{number}\n").into()));
    found.push(GpuFile::Link(drm.join("device"), "../..".into()));
    found.push(GpuFile::Link(
        Path::new("/sys/dev/char").join(&number),
        drm.clone(),
    ));
    found.push(GpuFile::Link(Path::new("/sys/class/drm").join(name), drm));
}
