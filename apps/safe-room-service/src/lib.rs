//! The safe room's service: what a request may say (`wire`), who is at the screen (`seat`), what could still read or type keys
//! (`keyboards`), and the room itself (`room`).

pub mod keyboards;
pub mod room;
pub mod save;
pub mod seat;
pub mod wire;
