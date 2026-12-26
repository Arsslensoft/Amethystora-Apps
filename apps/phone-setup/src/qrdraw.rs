//! Drawing a QR code: `qrencode` makes it (the text on its standard input), and the window draws the modules itself, black on white in
//! every theme so that a phone's camera reads it, and nothing is written to a file.

use std::io::Write;
use std::process::{Command, Stdio};

/// The modules of a QR code, dark or light
#[derive(Clone, Default)]
pub struct Modules {
    side: usize,
    cells: Vec<bool>,
}

impl Modules {
    pub fn side(&self) -> usize {
        self.side
    }

    pub fn dark(&self, column: usize, row: usize) -> bool {
        self.cells.get(row * self.side + column).copied().unwrap_or(false)
    }

    /// `qrencode -t ASCII`'s drawing: two characters a module, `##` for a dark one
    fn from_ascii(text: &str) -> Option<Modules> {
        let lines: Vec<&str> = text.lines().filter(|line| !line.is_empty()).collect();
        let side = lines.first()?.len() / 2;
        if side == 0 || lines.len() != side {
            return None;
        }
        let mut cells = Vec::with_capacity(side * side);
        for line in lines {
            if line.len() != side * 2 {
                return None;
            }
            cells.extend(line.as_bytes().chunks(2).map(|pair| pair[0] == b'#'));
        }
        Some(Modules { side, cells })
    }

    /// Blocks for the moment `qrencode` takes: call it off the window's thread
    pub fn encode(text: &str) -> Option<Modules> {
        let mut child = Command::new("/usr/bin/qrencode").args(["-t", "ASCII", "-m", "2", "-l", "M"]).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
        child.stdin.take()?.write_all(text.as_bytes()).ok()?;
        let out = child.wait_with_output().ok()?;
        out.status.success().then(|| Modules::from_ascii(&String::from_utf8_lossy(&out.stdout))).flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modules_are_read_from_the_drawing() {
        let modules = Modules::from_ascii("##  \n  ##\n").unwrap();
        assert_eq!(modules.side(), 2);
        assert!(modules.dark(0, 0) && !modules.dark(1, 0) && !modules.dark(0, 1) && modules.dark(1, 1));
        assert!(!modules.dark(5, 5));
    }

    #[test]
    fn a_drawing_that_is_not_square_is_refused() {
        assert!(Modules::from_ascii("").is_none());
        assert!(Modules::from_ascii("##  \n").is_none());
        assert!(Modules::from_ascii("##  \n  #\n").is_none());
    }
}
