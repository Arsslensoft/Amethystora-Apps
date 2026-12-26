//! A note's pictures, on the screen and in print. A note may come from somebody else (shared, imported), and a small file can claim a
//! picture far too large to hold: its size is read first, and one of too many pixels is not decoded.

use std::cell::Cell;
use std::rc::Rc;

use amethystora_ui::gtk::prelude::*;
use amethystora_ui::{gdk, glib};
use gdk::gdk_pixbuf::PixbufLoader;

/// As many as the shelf takes: a camera's largest pictures, and 256 MB in memory at the usual 4 bytes each
const MOST_PIXELS: u64 = 64_000_000;

/// And the bytes in memory for all the pictures of one note, which may name twenty of them: thirty of a phone's
const MOST_IN_A_NOTE: u64 = 1_600_000_000;

/// The most bytes a pixel of this file may take once decoded: 16 bits a colour in a PNG are kept, a TIFF may hold numbers of 32
fn pixel_bytes(bytes: &[u8]) -> u64 {
    match bytes {
        [0xff, 0xd8, ..] => 4,
        [0x89, b'P', b'N', b'G', ..] => if bytes.get(24) == Some(&16) { 8 } else { 4 },
        [b'I', b'I', ..] | [b'M', b'M', ..] => 16,
        _ => 8,
    }
}

/// The size a PNG or a JPEG says it has, read here: starting a decoder for it takes longer than the picture does, once a picture
fn header_size(bytes: &[u8]) -> Option<(i32, i32)> {
    let number = |at: usize, count: usize| bytes.get(at..at + count).map(|part| part.iter().fold(0u32, |sum, byte| sum << 8 | u32::from(*byte)));
    let side = |value: Option<u32>| i32::try_from(value?).ok();
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        // The header is the first chunk of every PNG that decodes
        return if bytes.get(12..16) == Some(b"IHDR") { side(number(16, 4)).zip(side(number(20, 4))) } else { None };
    }
    if !bytes.starts_with(&[0xff, 0xd8]) {
        return None;
    }
    // A JPEG: from one marker to the next, to the frame's, which holds the height and then the width
    let mut at = 2;
    while bytes.get(at) == Some(&0xff) {
        match *bytes.get(at + 1)? {
            0xff => at += 1,
            0x01 | 0xd0..=0xd8 => at += 2,
            0xc0..=0xc3 | 0xc5..=0xc7 | 0xc9..=0xcb | 0xcd..=0xcf => return side(number(at + 7, 2)).zip(side(number(at + 5, 2))),
            // Read past by the decoder as noise, or not one of a picture's: what follows is not where a length would say
            0x00 | 0x02..=0xbf | 0xd9 | 0xda => return None,
            _ => at += 2 + number(at + 2, 2)? as usize,
        }
    }
    None
}

/// A picture's width and height from the start of its file, and nothing of it decoded
fn size(bytes: &[u8]) -> Option<(i32, i32)> {
    header_size(bytes).or_else(|| loader_size(bytes))
}

fn loader_size(bytes: &[u8]) -> Option<(i32, i32)> {
    let loader = PixbufLoader::new();
    let size = Rc::new(Cell::new(None));
    let found = size.clone();
    loader.connect_size_prepared(move |loader, width, height| {
        found.set(Some((width, height)));
        // No picture is made at no size, as in the library's own reading of a file's size
        loader.set_size(0, 0);
    });
    for part in bytes.chunks(4096) {
        if loader.write(part).is_err() || size.get().is_some() {
            break;
        }
    }
    let _ = loader.close();
    size.get()
}

/// The pictures of one showing of a note, and the bytes left for them
pub struct Pictures(Cell<u64>);

impl Pictures {
    pub fn new() -> Self {
        Pictures(Cell::new(MOST_IN_A_NOTE))
    }

    /// Whether it is a picture, of no more pixels than are decoded, whose bytes are then taken from those left
    fn fits(&self, bytes: &[u8]) -> bool {
        let Some((width, height)) = size(bytes) else { return false };
        let pixels = u64::from(width.max(0).unsigned_abs()) * u64::from(height.max(0).unsigned_abs());
        let taken = pixels.saturating_mul(pixel_bytes(bytes));
        let fits = (1..=MOST_PIXELS).contains(&pixels) && taken <= self.0.get();
        if fits {
            self.0.set(self.0.get() - taken);
        }
        fits
    }

    /// The picture, unless it is none or has too many pixels
    pub fn texture(&self, bytes: Vec<u8>) -> Option<gdk::Texture> {
        if !self.fits(&bytes) {
            return None;
        }
        gdk::Texture::from_bytes(&glib::Bytes::from_owned(bytes)).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gdk::gdk_pixbuf::{Colorspace, Pixbuf};

    fn made(kind: &str) -> Vec<u8> {
        let pixbuf = Pixbuf::new(Colorspace::Rgb, false, 8, 40, 30).unwrap();
        pixbuf.fill(0x336699ff);
        pixbuf.save_to_bufferv(kind, &[]).unwrap()
    }

    fn crc(bytes: &[u8]) -> u32 {
        !bytes.iter().fold(!0u32, |sum, byte| (0..8).fold(sum ^ u32::from(*byte), |sum, _| if sum & 1 == 1 { (sum >> 1) ^ 0xedb8_8320 } else { sum >> 1 }))
    }

    #[test]
    fn a_picture_that_claims_too_many_pixels_is_not_decoded() {
        let texture = |bytes: Vec<u8>| Pictures::new().texture(bytes);
        for kind in ["png", "jpeg"] {
            assert_eq!((header_size(&made(kind)), loader_size(&made(kind))), (Some((40, 30)), Some((40, 30))), "{kind}");
            let picture = texture(made(kind)).unwrap_or_else(|| panic!("{kind} is shown"));
            assert_eq!((picture.width(), picture.height()), (40, 30), "{kind}");
        }
        // The same few bytes, saying they are 30 000 pixels on a side: 3.6 GB
        let mut bomb = made("png");
        bomb[16..20].copy_from_slice(&30_000u32.to_be_bytes());
        bomb[20..24].copy_from_slice(&30_000u32.to_be_bytes());
        let sum = crc(&bomb[12..29]);
        bomb[29..33].copy_from_slice(&sum.to_be_bytes());
        assert_eq!((header_size(&bomb), loader_size(&bomb)), (Some((30_000, 30_000)), Some((30_000, 30_000))));
        assert!(texture(bomb).is_none());
        assert!(texture(b"no picture".to_vec()).is_none());
        assert!(texture(Vec::new()).is_none());
        // What a decoder reads past as noise is not a part with a length: the frame inside that "part" is the real one
        let real = made("jpeg");
        let mut hidden = vec![0xff, 0xd8, 0xff, 0x00, 0x00, 0x06];
        hidden.extend([0x10; 4]);
        hidden.extend([0xff, 0xc0, 0, 17, 8, 0, 30, 0, 40]);
        assert_eq!(header_size(&hidden), None);
        // The size is then the decoder's own word, here a large frame before a small one
        let frame = (0..real.len()).find(|at| real[*at..].starts_with(&[0xff, 0xc0])).unwrap();
        let mut large = real.clone();
        large[frame + 5..frame + 9].copy_from_slice(&[0x23, 0x28, 0x23, 0x28]);
        let decoy = [0xff, 0xfe, 0, 11, 0xff, 0xc0, 0, 17, 8, 0, 30, 0, 40];
        let mut sly = vec![0xff, 0xd8, 0xff, 0x00];
        sly.extend(((large.len() - 2 + 4 + 2) as u16).to_be_bytes());
        sly.extend(&large[2..]);
        sly.extend(decoy);
        assert_ne!(size(&sly), Some((40, 30)));
        assert!(texture(sly).is_none());
        // Cut anywhere, a header is read or not, and nothing else
        for kind in ["png", "jpeg"] {
            let whole = made(kind);
            (0..whole.len().min(700)).for_each(|end| { header_size(&whole[..end]); });
        }
    }

    #[test]
    fn many_large_pictures_share_what_a_note_may_take() {
        let pictures = Pictures::new();
        let mut large = made("png");
        large[16..20].copy_from_slice(&8_000u32.to_be_bytes());
        large[20..24].copy_from_slice(&8_000u32.to_be_bytes());
        assert_eq!((0..20).filter(|_| pictures.fits(&large)).count(), 6);
        // With 16 bits a colour each takes twice as much
        let mut deep = large.clone();
        deep[24] = 16;
        let pictures_of_16 = Pictures::new();
        assert_eq!((0..20).filter(|_| pictures_of_16.fits(&deep)).count(), 3);
        // A small one still fits, and another showing starts again
        assert!(pictures.fits(&made("png")) && Pictures::new().fits(&large));
    }
}
