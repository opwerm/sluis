//! The passphrase of a key file, asked of the operator's terminal and of nothing else: not of an argument, the
//! environment or standard input, which other processes and the shell history can hold.
//!
//! The terminal is read without echo and without the line editing and the signals of the terminal, so Ctrl-C arrives as
//! a byte and the terminal is put back before the command ends.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};

use rustix::termios::{self, LocalModes, OptionalActions, SpecialCodeIndex, Termios};
use sluis_kit::cli::Refused;
use zeroize::Zeroizing;

const PROMPT: &str = "Passphrase of the key file: ";
const NO_TERMINAL: &str =
    "--identity: the key file is locked, and there is no terminal to ask its passphrase on";
const INTERRUPTED: &str = "--identity: no passphrase was given";
/// The longest passphrase, so that the buffer never grows and leaves a copy behind.
const MAX: usize = 1024;

/// Asks for the passphrase once, on `/dev/tty`.
///
/// # Errors
///
/// [`Refused`] when there is no terminal, the question is interrupted or the line is too long.
pub(super) fn ask_passphrase() -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| Refused(NO_TERMINAL.into()))?;
    let before = termios::tcgetattr(&tty).map_err(|_| Refused(NO_TERMINAL.into()))?;
    let mut quiet = before.clone();
    quiet.local_modes.remove(
        LocalModes::ECHO
            | LocalModes::ECHONL
            | LocalModes::ICANON
            | LocalModes::ISIG
            | LocalModes::IEXTEN,
    );
    quiet.special_codes[SpecialCodeIndex::VMIN] = 1;
    quiet.special_codes[SpecialCodeIndex::VTIME] = 0;
    // Put back on every way out, also when the change below is made only in part.
    let restore = Restore { tty, before };
    termios::tcsetattr(&restore.tty, OptionalActions::Flush, &quiet)?;
    (&restore.tty).write_all(PROMPT.as_bytes())?;
    read_line(&restore.tty, &restore.before)
}

struct Restore {
    tty: File,
    before: Termios,
}

impl Drop for Restore {
    fn drop(&mut self) {
        // Nothing can be done about a terminal that does not take its settings back.
        let _ = termios::tcsetattr(&self.tty, OptionalActions::Flush, &self.before);
        let _ = (&self.tty).write_all(b"\n");
    }
}

/// The line that is typed, without its end: what the line editing of the terminal would have done is done here.
fn read_line(mut tty: &File, modes: &Termios) -> anyhow::Result<Zeroizing<Vec<u8>>> {
    let code = |index| modes.special_codes[index];
    let mut line = Zeroizing::new(Vec::with_capacity(MAX));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        if tty.read(&mut byte[..])? == 0 {
            return Err(Refused(INTERRUPTED.into()).into());
        }
        let c = byte[0];
        if c == b'\n' || c == b'\r' {
            return Ok(line);
        } else if c == code(SpecialCodeIndex::VINTR)
            || c == code(SpecialCodeIndex::VQUIT)
            || c == code(SpecialCodeIndex::VEOF)
        {
            return Err(Refused(INTERRUPTED.into()).into());
        } else if c == code(SpecialCodeIndex::VERASE) || c == 0x08 {
            // One character of UTF-8: its following bytes, then its first.
            while line.pop().is_some_and(|b| b & 0xc0 == 0x80) {}
        } else if c == code(SpecialCodeIndex::VKILL) {
            line.clear();
        } else if line.len() < MAX {
            line.push(c);
        } else {
            return Err(Refused("--identity: the passphrase is too long".into()).into());
        }
    }
}
