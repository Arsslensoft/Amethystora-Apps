//! A page drawn again keeps its place: where it was scrolled to, what had the keyboard's focus in it and what was
//! being typed there. The windows read the machine again whenever something changes (live.rs), when they come back
//! to the front and on a timer, and draw the page again from what they read; the person reading or working in it
//! never has it jump to the top or lose the focus under them for that (the maintainer's rule of 2026-12-01).
//!
//! - A page told the same thing again is not drawn again at all: [`Drawn`] says whether what it is drawn from changed.
//! - One drawn again is put back where it was ([`keep`], then [`Kept::restore`]). The scroll cannot simply be set back
//!   after drawing: the new page is only measured when GTK next lays the window out, a frame or more later, and a
//!   page that fills in a few rows a frame (`ui::in_frames`) grows over many. Set back at once, the value still fits
//!   the old page's length and stays, until the new page is laid out shorter and GTK clamps it to its end; it would
//!   never come back. So the place is held instead: put back each time the page's length changes, until the page
//!   has settled or the person scrolls.
//! - While a menu or a list to pick from is open in the page, it is not drawn again under it ([`when_closed`]).

use std::cell::{Cell, RefCell};
use std::fmt::{Debug, Write as _};
use std::hash::{DefaultHasher, Hasher};
use std::rc::Rc;
use std::time::Duration;

use gtk::glib;
use gtk::prelude::*;

/// How long a held place waits for the page's length to change again before it lets go
const SETTLE: Duration = Duration::from_millis(1000);
/// ...and at most, for a page that never stops changing
const LONGEST: Duration = Duration::from_secs(10);
/// The frames the focus waits for its widget to be drawn again, a long list filling in a few rows a frame
const FOCUS_FRAMES: u32 = 240;

// --- Drawn from the same ------------------------------------------------------------------------------------------

/// What a page was last drawn from, so that being told the same again draws nothing
#[derive(Default)]
pub struct Drawn(Cell<Option<u64>>);

impl Drawn {
    /// Whether `from` differs from what the page was last drawn from, which it now is
    pub fn changed(&self, from: &impl Debug) -> bool {
        let print = fingerprint(from);
        self.0.replace(Some(print)) != Some(print)
    }

    /// The page is drawn again whatever it is told next: something it was not drawn from changed
    pub fn forget(&self) {
        self.0.set(None);
    }
}

/// A short print of everything `value` holds, as its Debug form writes it, without keeping that text
pub fn fingerprint(value: &impl Debug) -> u64 {
    struct Hashing(DefaultHasher);
    impl std::fmt::Write for Hashing {
        fn write_str(&mut self, text: &str) -> std::fmt::Result {
            self.0.write(text.as_bytes());
            Ok(())
        }
    }
    let mut hashing = Hashing(DefaultHasher::new());
    let _ = write!(hashing, "{value:?}");
    hashing.0.finish()
}

// --- The scroll held ------------------------------------------------------------------------------------------------

/// Where the place is put back: where it was, or as far down as a shorter page goes
fn held(top: f64, lower: f64, upper: f64, page: f64) -> f64 {
    top.min(upper - page).max(lower)
}

/// What a hold does when its adjustment changes
#[derive(Debug, PartialEq)]
enum Step {
    /// Where it should be already
    Stay,
    /// Put back there: the page was laid out at another length
    Put(f64),
    /// Moved by something else, the person or the app scrolling to something: the hold lets go
    Release,
}

/// What a hold that last put the page at `last`, to be at `top`, does when the adjustment is at `value` within
/// `lower`, `upper` and `page`. GTK's own clamping of `last` to a shorter page is the hold's doing; any other value was
/// set by somebody else. GTK sets a new length and a new value together and says the length changed first (`changed`,
/// then `value-changed`), so a value somebody else set is seen here before it is seen as a move.
fn step(top: f64, last: f64, value: f64, lower: f64, upper: f64, page: f64) -> Step {
    let clamped = held(last, lower, upper, page);
    if (value - last).abs() > 0.5 && (value - clamped).abs() > 0.5 {
        return Step::Release;
    }
    let want = held(top, lower, upper, page);
    if (value - want).abs() > 0.5 { Step::Put(want) } else { Step::Stay }
}

struct Hold {
    adjustment: glib::WeakRef<gtk::Adjustment>,
    top: f64,
    /// Where the hold last put the page
    last: Cell<f64>,
    handlers: RefCell<Vec<glib::SignalHandlerId>>,
    settle: RefCell<Option<glib::SourceId>>,
    longest: RefCell<Option<glib::SourceId>>,
}

thread_local! {
    /// The places held now, one an adjustment at most
    static HOLDS: RefCell<Vec<Rc<Hold>>> = const { RefCell::new(Vec::new()) };
}

impl Hold {
    fn release(&self) {
        if let Some(adjustment) = self.adjustment.upgrade() {
            for handler in self.handlers.take() {
                adjustment.disconnect(handler);
            }
        }
        for source in [self.settle.take(), self.longest.take()].into_iter().flatten() {
            source.remove();
        }
        HOLDS.with(|holds| holds.borrow_mut().retain(|hold| !std::ptr::eq(Rc::as_ptr(hold), self)));
    }

    /// Lets go once the page has not changed length for a moment
    fn settle_later(self: &Rc<Self>) {
        if let Some(source) = self.settle.take() {
            source.remove();
        }
        let weak = Rc::downgrade(self);
        let source = glib::timeout_add_local_once(SETTLE, move || {
            if let Some(hold) = weak.upgrade() {
                hold.settle.take();
                hold.release();
            }
        });
        self.settle.replace(Some(source));
    }

    /// What the adjustment's change asks of the hold, done
    fn on(self: &Rc<Self>, adjustment: &gtk::Adjustment) -> bool {
        match step(self.top, self.last.get(), adjustment.value(), adjustment.lower(), adjustment.upper(), adjustment.page_size()) {
            Step::Release => {
                self.release();
                false
            }
            Step::Put(want) => {
                self.last.set(want);
                adjustment.set_value(want);
                true
            }
            Step::Stay => {
                self.last.set(adjustment.value());
                true
            }
        }
    }
}

/// The place held on `adjustment` now, if a page drawn again is still being put back there
fn holding(adjustment: &gtk::Adjustment) -> Option<Rc<Hold>> {
    HOLDS.with(|holds| holds.borrow().iter().find(|hold| hold.adjustment.upgrade().as_ref() == Some(adjustment)).cloned())
}

/// Where `adjustment` is, or where a hold still putting a page back means it to be
pub fn place(adjustment: &gtk::Adjustment) -> f64 {
    holding(adjustment).map_or_else(|| adjustment.value(), |hold| hold.top)
}

/// The place held on `adjustment`, if any, let go: before the app scrolls it to something itself
pub fn release(adjustment: &gtk::Adjustment) {
    if let Some(hold) = holding(adjustment) {
        hold.release();
    }
}

/// `adjustment` at `top`, now and each time the page's length changes as it is laid out and fills in, until it has
/// settled, the person or the app scrolls it elsewhere, or another place is held there
pub fn hold(adjustment: &gtk::Adjustment, top: f64) {
    release(adjustment);
    adjustment.set_value(top);
    let hold = Rc::new(Hold {
        adjustment: adjustment.downgrade(),
        top,
        last: Cell::new(adjustment.value()),
        handlers: RefCell::new(Vec::new()),
        settle: RefCell::new(None),
        longest: RefCell::new(None),
    });
    // Laid out again: the length changed, and GTK clamped the place to it if it is shorter
    let weak = Rc::downgrade(&hold);
    let changed = adjustment.connect_changed(move |adjustment| {
        let Some(hold) = weak.upgrade() else { return };
        if hold.on(adjustment) {
            hold.settle_later();
        }
    });
    let weak = Rc::downgrade(&hold);
    let value = adjustment.connect_value_changed(move |adjustment| {
        let Some(hold) = weak.upgrade() else { return };
        // A move alone, the length the same: anything but the hold's own clamped place lets go
        if step(hold.top, hold.last.get(), adjustment.value(), adjustment.lower(), adjustment.upper(), adjustment.page_size()) == Step::Release {
            hold.release();
        }
    });
    hold.handlers.replace(vec![changed, value]);
    hold.settle_later();
    let weak = Rc::downgrade(&hold);
    let longest = glib::timeout_add_local_once(LONGEST, move || {
        if let Some(hold) = weak.upgrade() {
            hold.longest.take();
            hold.release();
        }
    });
    hold.longest.replace(Some(longest));
    HOLDS.with(|holds| holds.borrow_mut().push(hold));
}

/// Back to the top, for a page that shows something else now: a place still held there is let go
pub fn to_top(adjustment: &gtk::Adjustment) {
    release(adjustment);
    adjustment.set_value(adjustment.lower());
}

// --- The focus ---------------------------------------------------------------------------------------------------

/// The most labels read for what a widget and the item it is in say
const KEY_LABELS: usize = 24;

/// The widget that had the focus in a part of the page: where it was in it, the child at each step down, and what it
/// and the item it is in said, so that it is given back to the same thing and never to another that has moved into
/// its place (a row added above it): Enter would act on that one
pub struct Focus {
    path: Vec<usize>,
    kind: glib::Type,
    key: Key,
    /// Where the caret was in a field
    position: Option<i32>,
}

/// Whether the focus is in `within`
pub fn has_focus(within: &impl IsA<gtk::Widget>) -> bool {
    let within = within.as_ref();
    within.root().and_then(|root| root.focus()).is_some_and(|focus| &focus == within || focus.is_ancestor(within))
}

/// The words of the labels in `widget`, and of a button's or a field's own, in order, at most so many
fn words_in(widget: &gtk::Widget, out: &mut Vec<String>) {
    if out.len() >= KEY_LABELS {
        return;
    }
    if let Some(label) = widget.downcast_ref::<gtk::Label>() {
        out.push(label.label().to_string());
    } else if let Some(button) = widget.downcast_ref::<gtk::Button>()
        && let Some(label) = button.label()
    {
        out.push(label.to_string());
    }
    let mut child = widget.first_child();
    while let Some(next) = child {
        words_in(&next, out);
        child = next.next_sibling();
    }
}

/// What tells a widget from another of its kind
#[derive(PartialEq)]
struct Key {
    name: String,
    /// What it says itself, which may change as it is used ("Expand all", then "Collapse all")
    own: Vec<String>,
    /// The first words of the nearest part of the page around it that says more: the item it acts on, a row's title
    /// for its button or its switch
    item: Option<String>,
}

impl Key {
    /// The same widget, at the place it had: of the same item, whatever it says itself now
    fn same_item(&self, other: &Key) -> bool {
        self.name == other.name && self.item == other.item
    }
}

fn key_of(widget: &gtk::Widget, within: &gtk::Widget) -> Key {
    let mut own = Vec::new();
    words_in(widget, &mut own);
    let mut item = None;
    let mut at = widget.parent();
    while let Some(parent) = at.filter(|parent| parent != within && !parent.is::<gtk::Viewport>()) {
        let mut words = Vec::new();
        words_in(&parent, &mut words);
        if words != own {
            item = words.into_iter().find(|word| !own.contains(word));
            break;
        }
        at = parent.parent();
    }
    Key { name: widget.widget_name().to_string(), own, item }
}

/// The widget of `kind` in `within` whose key is `key`, wherever it moved to
fn find_keyed(within: &gtk::Widget, kind: glib::Type, key: &Key) -> Option<gtk::Widget> {
    let mut stack = vec![within.clone()];
    while let Some(widget) = stack.pop() {
        if widget.type_() == kind && key_of(&widget, within) == *key {
            return Some(widget);
        }
        let mut child = widget.last_child();
        while let Some(previous) = child {
            child = previous.prev_sibling();
            stack.push(previous);
        }
    }
    None
}

impl Focus {
    /// The focus, if it is in `within`, taken to no widget before `within` is drawn again: GTK would otherwise hand it
    /// to the next widget it finds as the old one leaves, and scroll to that
    pub fn take(within: &impl IsA<gtk::Widget>) -> Option<Focus> {
        let within = within.as_ref();
        let root = within.root()?;
        let focused = root.focus()?;
        let path = path_to(within, &focused)?;
        let position = focused.dynamic_cast_ref::<gtk::Editable>().map(|field| field.position());
        let key = key_of(&focused, within);
        root.set_focus(None::<&gtk::Widget>);
        Some(Focus { path, kind: focused.type_(), key, position })
    }

    /// The same widget in `within` drawn again: at the same place, else wherever it moved to; None while it is not there
    fn find(&self, within: &gtk::Widget) -> Option<gtk::Widget> {
        at_path(within, &self.path)
            .filter(|widget| widget.type_() == self.kind && key_of(widget, within).same_item(&self.key))
            .or_else(|| find_keyed(within, self.kind, &self.key))
            .filter(|widget| widget.is_mapped())
    }

    /// The focus given back to the same widget in `within`, drawn again: at once if it is there, else once it is,
    /// unless the person has put the focus somewhere meanwhile
    pub fn give_back(self, within: &impl IsA<gtk::Widget>) {
        let within = within.as_ref();
        if let Some(widget) = self.find(within) {
            give_focus(&widget, self.position);
            return;
        }
        let frames = Cell::new(0);
        within.add_tick_callback(move |within, _| {
            frames.set(frames.get() + 1);
            let Some(root) = within.root() else { return glib::ControlFlow::Break };
            if root.focus().is_some() {
                return glib::ControlFlow::Break;
            }
            // Looked for every few frames while a long list fills in: each look reads every widget of its kind
            if (frames.get() % 4 == 1 || frames.get() >= FOCUS_FRAMES)
                && let Some(widget) = self.find(within)
            {
                give_focus(&widget, self.position);
                return glib::ControlFlow::Break;
            }
            if frames.get() < FOCUS_FRAMES { glib::ControlFlow::Continue } else { glib::ControlFlow::Break }
        });
    }
}

/// The steps down from `within` to `widget`, or None when it is not in it
fn path_to(within: &gtk::Widget, widget: &gtk::Widget) -> Option<Vec<usize>> {
    let mut path = Vec::new();
    let mut at = widget.clone();
    while &at != within {
        let parent = at.parent()?;
        let mut index = 0;
        let mut child = parent.first_child();
        while let Some(sibling) = child {
            if sibling == at {
                break;
            }
            index += 1;
            child = sibling.next_sibling();
        }
        path.push(index);
        at = parent;
    }
    path.reverse();
    Some(path)
}

fn at_path(within: &gtk::Widget, path: &[usize]) -> Option<gtk::Widget> {
    let mut at = within.clone();
    for &index in path {
        let mut child = at.first_child();
        for _ in 0..index {
            child = child?.next_sibling();
        }
        at = child?;
    }
    Some(at)
}

/// Where a scrolled page was and what had the focus in it, taken before the page is drawn again
pub struct Kept {
    adjustment: gtk::Adjustment,
    top: f64,
    within: gtk::Widget,
    focus: Option<Focus>,
}

/// Takes the place of `within`, the part of the page in `scroller` that is about to be drawn again. The focus, if it
/// is in that part, goes to no widget meanwhile: GTK would otherwise hand it to the next widget it finds as the old
/// one leaves, and scroll to that.
pub fn keep(scroller: &gtk::ScrolledWindow, within: &impl IsA<gtk::Widget>) -> Kept {
    let adjustment = scroller.vadjustment();
    Kept { top: place(&adjustment), adjustment, within: within.as_ref().clone(), focus: Focus::take(within) }
}

impl Kept {
    /// Where the page was scrolled to
    pub fn top(&self) -> f64 {
        self.top
    }

    /// The page drawn again: back where it was, and the focus on the same widget once it has been drawn again
    pub fn restore(self) {
        hold(&self.adjustment, self.top);
        if let Some(focus) = self.focus {
            focus.give_back(&self.within);
        }
    }

    /// The page shows something else now: from its top, and the focus, if it was in the page, on its first widget that
    /// takes it rather than on none
    pub fn restart(self) {
        to_top(&self.adjustment);
        if self.focus.is_none() {
            return;
        }
        let first = |within: &gtk::Widget| within.is_mapped() && within.child_focus(gtk::DirectionType::TabForward);
        if first(&self.within) {
            return;
        }
        let frames = Cell::new(0);
        self.within.add_tick_callback(move |within, _| {
            frames.set(frames.get() + 1);
            let done = within.root().is_none_or(|root| root.focus().is_some()) || first(within) || frames.get() >= FOCUS_FRAMES;
            if done { glib::ControlFlow::Break } else { glib::ControlFlow::Continue }
        });
    }
}

/// The focus to `widget` where it already is on the screen: its scrolled page is not moved to it, and a field keeps
/// its caret rather than having its text selected. A widget that no longer takes it is given none.
fn give_focus(widget: &gtk::Widget, position: Option<i32>) {
    if !widget.is_sensitive() || !widget.is_focusable() {
        return;
    }
    let viewport = widget.ancestor(gtk::Viewport::static_type()).and_downcast::<gtk::Viewport>();
    let scrolls = viewport.as_ref().is_some_and(|viewport| viewport.is_scroll_to_focus());
    if let Some(viewport) = viewport.as_ref().filter(|_| scrolls) {
        viewport.set_scroll_to_focus(false);
    }
    if let Some(field) = widget.downcast_ref::<gtk::Text>() {
        field.grab_focus_without_selecting();
    } else if let Some(field) = widget.downcast_ref::<gtk::Entry>() {
        field.grab_focus_without_selecting();
    } else {
        widget.grab_focus();
    }
    if let (Some(position), Some(field)) = (position, widget.dynamic_cast_ref::<gtk::Editable>()) {
        field.set_position(position);
    }
    if let Some(viewport) = viewport.filter(|_| scrolls) {
        viewport.set_scroll_to_focus(true);
    }
}

// --- What is open in the page ------------------------------------------------------------------------------------

/// A menu or a list to pick from that is open in `within`, which drawing it again would close under the person
pub fn open_popover(within: &impl IsA<gtk::Widget>) -> Option<gtk::Popover> {
    let mut stack = vec![within.as_ref().clone()];
    while let Some(widget) = stack.pop() {
        if let Some(popover) = widget.downcast_ref::<gtk::Popover>()
            && popover.is_visible()
        {
            return Some(popover.clone());
        }
        let mut child = widget.first_child();
        while let Some(next) = child {
            child = next.next_sibling();
            stack.push(next);
        }
    }
    None
}

/// The redraw waiting for a popover to close, replaced by a newer one asked for while it is open
type Waiting = Rc<RefCell<Option<Box<dyn FnOnce()>>>>;

thread_local! {
    /// What waits for each open popover to close: one redraw each, the newest asked for
    static WAITING: RefCell<Vec<(glib::WeakRef<gtk::Popover>, Waiting)>> = const { RefCell::new(Vec::new()) };
}

/// Whether something is open in `within`; if it is, `then` runs once it has closed, instead of now. Asked again
/// while it is open, the newest `then` takes the place of the one waiting: one redraw on closing, not one for each ask.
pub fn when_closed(within: &impl IsA<gtk::Widget>, then: impl FnOnce() + 'static) -> bool {
    let Some(popover) = open_popover(within) else { return false };
    let waiting = WAITING.with(|waiting| {
        let mut waiting = waiting.borrow_mut();
        waiting.retain(|(open, _)| open.upgrade().is_some());
        waiting.iter().find(|(open, _)| open.upgrade().as_ref() == Some(&popover)).map(|(_, slot)| slot.clone())
    });
    if let Some(slot) = waiting {
        slot.replace(Some(Box::new(then)));
        return true;
    }
    let slot: Waiting = Rc::new(RefCell::new(Some(Box::new(then))));
    let handler: Rc<RefCell<Option<glib::SignalHandlerId>>> = Rc::new(RefCell::new(None));
    let (own, waiting) = (handler.clone(), slot.clone());
    let id = popover.connect_closed(move |popover| {
        if let Some(id) = own.take() {
            popover.disconnect(id);
        }
        WAITING.with(|all| all.borrow_mut().retain(|(open, _)| open.upgrade().is_some_and(|open| &open != popover)));
        if let Some(then) = waiting.take() {
            // After the popover's own work on closing, a picked choice's among it
            glib::idle_add_local_once(then);
        }
    });
    handler.replace(Some(id));
    WAITING.with(|all| all.borrow_mut().push((popover.downgrade(), slot)));
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_again_draws_nothing() {
        let drawn = Drawn::default();
        assert!(drawn.changed(&("apps", vec![1, 2, 3])));
        assert!(!drawn.changed(&("apps", vec![1, 2, 3])));
        assert!(drawn.changed(&("apps", vec![1, 2, 4])));
        assert!(!drawn.changed(&("apps", vec![1, 2, 4])));
        drawn.forget();
        assert!(drawn.changed(&("apps", vec![1, 2, 4])));
    }

    #[test]
    fn prints_differ_with_what_they_hold() {
        assert_eq!(fingerprint(&Some(1.5)), fingerprint(&Some(1.5)));
        assert_ne!(fingerprint(&Some(1.5)), fingerprint(&Some(2.5)));
        assert_ne!(fingerprint(&("a", "bc")), fingerprint(&("ab", "c")));
    }

    #[test]
    fn held_where_it_was_or_at_the_end_of_a_shorter_page() {
        // Long enough: where it was
        assert_eq!(held(500.0, 0.0, 2000.0, 600.0), 500.0);
        // Laid out shorter while it fills in: as far down as it goes
        assert_eq!(held(500.0, 0.0, 900.0, 600.0), 300.0);
        // Shorter than the window: at its top
        assert_eq!(held(500.0, 0.0, 400.0, 600.0), 0.0);
        assert_eq!(held(0.0, 0.0, 2000.0, 600.0), 0.0);
    }

    #[test]
    fn a_shorter_layout_is_put_back_once_long_enough() {
        // Held at 500, laid out shorter: GTK clamped it to 300, the hold's own last place clamped, which it stays at
        assert_eq!(step(500.0, 500.0, 300.0, 0.0, 900.0, 600.0), Step::Stay);
        // ...then long enough again: put back at 500
        assert_eq!(step(500.0, 300.0, 300.0, 0.0, 2000.0, 600.0), Step::Put(500.0));
        // ...and there it stays as the rest fills in
        assert_eq!(step(500.0, 500.0, 500.0, 0.0, 3000.0, 600.0), Step::Stay);
        // Shorter than the window: at its top
        assert_eq!(step(500.0, 500.0, 0.0, 0.0, 400.0, 600.0), Step::Stay);
    }

    #[test]
    fn the_person_scrolling_lets_go() {
        assert_eq!(step(500.0, 500.0, 420.0, 0.0, 2000.0, 600.0), Step::Release);
        assert_eq!(step(500.0, 500.2, 500.0, 0.0, 2000.0, 600.0), Step::Stay);
        // Scrolled up while the page is still short
        assert_eq!(step(500.0, 300.0, 120.0, 0.0, 900.0, 600.0), Step::Release);
    }

    #[test]
    fn a_value_set_with_a_new_length_lets_go_rather_than_being_put_back() {
        // A list scrolled to an item as it is laid out: GTK sets the length and the value at once and says the length
        // changed first. The hold, at 0, must not take it back to 0.
        assert_eq!(step(0.0, 0.0, 1400.0, 0.0, 5000.0, 600.0), Step::Release);
        // Its own place clamped by the same new length is still its own
        assert_eq!(step(800.0, 800.0, 400.0, 0.0, 1000.0, 600.0), Step::Stay);
    }
}
