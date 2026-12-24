//! The factors beside the password. Each factor system-auth turns on runs in a child of its own: the child loads that module
//! from /usr/lib64/security and calls it with system-auth's arguments, on its copy of the PAM handle, through a conversation
//! that says nothing and answers no question (so a key that wants its PIN typed simply fails). Its result comes back on a pipe.
//!
//! This process meanwhile shows one line naming the factors and asks for the password through the real conversation. polkit's
//! helper reads the answer with fgets() on its standard input, which blocks; a child that succeeded sends this thread `WAKE`
//! every 200 ms until it is stopped, and the handler for it is installed without SA_RESTART, so the read gives way with EINTR
//! and the prompt fails. Sending it again and again covers a child that succeeded before the read began. Whatever ended the
//! prompt, every child is then killed and reaped, and the signals are put back as they were, before the module answers.

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::mem::zeroed;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use crate::decide::{self, Factor, Prompt, Verdict};
use crate::setup::Setup;
use crate::{
    AuthenticateFn, ConvFn, PAM_AUTHTOK, PAM_BUF_ERR, PAM_CONV, PAM_CONV_ERR, PAM_ERROR_MSG,
    PAM_IGNORE, PAM_PROMPT_ECHO_OFF, PAM_SUCCESS, PAM_SYSTEM_ERR, PAM_TEXT_INFO, PamConv,
    PamHandle, PamMessage, PamResponse, pam_get_item, pam_set_item,
};

/// What a child that succeeded sends this process's thread
const WAKE: c_int = libc::SIGUSR1;
/// How often it sends it, until it is stopped
const WAKE_EVERY: libc::timespec = libc::timespec {
    tv_sec: 0,
    tv_nsec: 200_000_000,
};
/// How long the prompt waits for factors that cannot run at all (no reader, no key, nothing enrolled) to say so, so that the
/// line above it names only those that can
const SETTLE: Duration = Duration::from_millis(250);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Waiting,
    Failed,
    Succeeded,
}

struct Child {
    pid: libc::pid_t,
    /// The read end of its pipe: one byte, 1 when the factor succeeded, 0 or nothing when it did not
    fd: c_int,
    factor: Factor,
    state: State,
}

/// The thread that asks for the password, which a child that succeeded wakes
#[derive(Clone, Copy)]
struct Asker {
    process: libc::pid_t,
    thread: libc::pid_t,
}

/// What was typed, wiped and freed when dropped: it is never copied anywhere but PAM_AUTHTOK
struct Secret(*mut c_char);

impl Drop for Secret {
    fn drop(&mut self) {
        unsafe {
            let length = libc::strlen(self.0);
            for i in 0..length {
                std::ptr::write_volatile(self.0.add(i), 0);
            }
            libc::free(self.0.cast());
        }
    }
}

extern "C" fn wake(_signal: c_int) {}

fn errno() -> c_int {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn wake_set() -> libc::sigset_t {
    unsafe {
        let mut set: libc::sigset_t = zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, WAKE);
        set
    }
}

/// The dispositions and mask this module changes, to put back
struct Signals {
    wake: libc::sigaction,
    child: libc::sigaction,
    mask: libc::sigset_t,
}

impl Signals {
    /// `WAKE` to a handler that does nothing, without SA_RESTART, and unblocked on this thread; SIGCHLD to its default, so
    /// that no handler of the program's reaps the children first or interrupts the prompt when a factor gives up
    unsafe fn install() -> Option<Signals> {
        unsafe {
            let mut action: libc::sigaction = zeroed();
            action.sa_sigaction = wake as extern "C" fn(c_int) as libc::sighandler_t;
            action.sa_flags = 0;
            libc::sigemptyset(&mut action.sa_mask);
            let mut old_wake: libc::sigaction = zeroed();
            if libc::sigaction(WAKE, &action, &mut old_wake) != 0 {
                return None;
            }
            let mut default: libc::sigaction = zeroed();
            default.sa_sigaction = libc::SIG_DFL;
            let mut old_child: libc::sigaction = zeroed();
            if libc::sigaction(libc::SIGCHLD, &default, &mut old_child) != 0 {
                libc::sigaction(WAKE, &old_wake, null_mut());
                return None;
            }
            let set = wake_set();
            let mut mask: libc::sigset_t = zeroed();
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, &mut mask);
            Some(Signals {
                wake: old_wake,
                child: old_child,
                mask,
            })
        }
    }

    /// Only once every child is reaped, so that none can send `WAKE` after: any still pending is taken first, and then
    /// what the program had is put back
    unsafe fn restore(self) {
        unsafe {
            let set = wake_set();
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, null_mut());
            let now = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            while libc::sigtimedwait(&set, null_mut(), &now) == WAKE {}
            libc::sigaction(WAKE, &self.wake, null_mut());
            libc::sigaction(libc::SIGCHLD, &self.child, null_mut());
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.mask, null_mut());
        }
    }
}

/// The children's conversation: messages are dropped, and a question fails the conversation
unsafe extern "C" fn silent(
    count: c_int,
    messages: *mut *const PamMessage,
    responses: *mut *mut PamResponse,
    _appdata: *mut c_void,
) -> c_int {
    if count <= 0 || messages.is_null() || responses.is_null() {
        return PAM_CONV_ERR;
    }
    for i in 0..count as usize {
        let message = unsafe { *messages.add(i) };
        if message.is_null() {
            return PAM_CONV_ERR;
        }
        let style = unsafe { (*message).msg_style };
        if style != PAM_TEXT_INFO && style != PAM_ERROR_MSG {
            return PAM_CONV_ERR;
        }
    }
    let list = unsafe { libc::calloc(count as usize, std::mem::size_of::<PamResponse>()) }
        .cast::<PamResponse>();
    if list.is_null() {
        return PAM_BUF_ERR;
    }
    unsafe { *responses = list };
    PAM_SUCCESS
}

/// In the child: the factor's module, called as system-auth would call it, and its answer sent back. A child that
/// succeeded keeps waking the prompt until it is killed, or until this process is gone
unsafe fn child(
    pamh: *mut PamHandle,
    flags: c_int,
    module: &CStr,
    argv: &[*const c_char],
    write_end: c_int,
    others: &[c_int],
    asker: Asker,
) -> ! {
    unsafe {
        libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL as libc::c_ulong);
        if libc::getppid() != asker.process {
            libc::_exit(1);
        }
        for fd in others {
            libc::close(*fd);
        }
        // Never the prompt's input or output, whatever the module writes or reads
        let null_fd = libc::open(c"/dev/null".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC);
        if null_fd < 0 || libc::dup2(null_fd, 0) < 0 || libc::dup2(null_fd, 1) < 0 {
            libc::_exit(1);
        }
        if null_fd > 2 {
            libc::close(null_fd);
        }
        let conversation = PamConv {
            conv: Some(silent as ConvFn),
            appdata_ptr: null_mut(),
        };
        let mut ok =
            pam_set_item(pamh, PAM_CONV, (&conversation as *const PamConv).cast()) == PAM_SUCCESS;
        if ok {
            let handle = libc::dlopen(module.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL);
            let symbol = if handle.is_null() {
                null_mut()
            } else {
                libc::dlsym(handle, c"pam_sm_authenticate".as_ptr())
            };
            ok = !symbol.is_null() && {
                let authenticate: AuthenticateFn = std::mem::transmute(symbol);
                authenticate(pamh, flags, argv.len() as c_int, argv.as_ptr()) == PAM_SUCCESS
            };
        }
        let byte = [ok as u8];
        libc::write(write_end, byte.as_ptr().cast(), 1);
        while ok && libc::getppid() == asker.process {
            libc::syscall(libc::SYS_tgkill, asker.process, asker.thread, WAKE);
            libc::nanosleep(&WAKE_EVERY, null_mut());
        }
        libc::_exit(0)
    }
}

/// A child for FACTOR, or None when there is no pipe or process to be had (the factor is then simply not offered)
unsafe fn spawn(
    pamh: *mut PamHandle,
    flags: c_int,
    factor: Factor,
    args: &[CString],
    others: &[c_int],
    asker: Asker,
) -> Option<Child> {
    let argv: Vec<*const c_char> = args.iter().map(|a| a.as_ptr()).collect();
    let mut fds = [0; 2];
    unsafe {
        if libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) != 0 {
            return None;
        }
        match libc::fork() {
            -1 => {
                libc::close(fds[0]);
                libc::close(fds[1]);
                None
            }
            0 => {
                libc::close(fds[0]);
                child(pamh, flags, factor.module(), &argv, fds[1], others, asker)
            }
            pid => {
                libc::close(fds[1]);
                Some(Child {
                    pid,
                    fd: fds[0],
                    factor,
                    state: State::Waiting,
                })
            }
        }
    }
}

/// A child's byte, once its pipe has something to read or is closed
unsafe fn read_state(fd: c_int) -> State {
    let mut byte = [0u8; 1];
    loop {
        match unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) } {
            1 if byte[0] == 1 => return State::Succeeded,
            -1 if errno() == libc::EINTR => continue,
            _ => return State::Failed,
        }
    }
}

/// Waits up to WITHIN for children to answer, and stops early once each has or one succeeded
unsafe fn settle(children: &mut [Child], within: Duration) {
    let deadline = Instant::now() + within;
    loop {
        if children.iter().any(|c| c.state == State::Succeeded) {
            return;
        }
        let waiting: Vec<usize> = (0..children.len())
            .filter(|&i| children[i].state == State::Waiting)
            .collect();
        let left = deadline.saturating_duration_since(Instant::now());
        if waiting.is_empty() || left.is_zero() {
            return;
        }
        let mut polled: Vec<libc::pollfd> = waiting
            .iter()
            .map(|&i| libc::pollfd {
                fd: children[i].fd,
                events: libc::POLLIN,
                revents: 0,
            })
            .collect();
        let ready = unsafe {
            libc::poll(
                polled.as_mut_ptr(),
                polled.len() as libc::nfds_t,
                left.as_millis().max(1) as c_int,
            )
        };
        if ready < 0 {
            if errno() == libc::EINTR {
                continue;
            }
            return;
        }
        for (k, entry) in polled.iter().enumerate() {
            if entry.revents != 0 {
                children[waiting[k]].state = unsafe { read_state(entry.fd) };
            }
        }
    }
}

/// Every child killed and reaped, every pipe read and closed: whether any factor succeeded
unsafe fn finish(children: &mut [Child]) -> bool {
    unsafe {
        for c in children.iter() {
            libc::kill(c.pid, libc::SIGKILL);
        }
        for c in children.iter() {
            while libc::waitpid(c.pid, null_mut(), 0) == -1 && errno() == libc::EINTR {}
        }
        for c in children.iter_mut() {
            // The child is gone, so its pipe holds its byte or is at its end: this read never waits
            if c.state == State::Waiting {
                c.state = read_state(c.fd);
            }
            libc::close(c.fd);
        }
    }
    children.iter().any(|c| c.state == State::Succeeded)
}

/// One message through the program's conversation, and its answer when it has one
unsafe fn say(
    conv: ConvFn,
    appdata: *mut c_void,
    style: c_int,
    text: &CStr,
) -> Result<Option<Secret>, c_int> {
    let message = PamMessage {
        msg_style: style,
        msg: text.as_ptr(),
    };
    let mut list = [&message as *const PamMessage];
    let mut responses: *mut PamResponse = null_mut();
    let rc = unsafe { conv(1, list.as_mut_ptr(), &mut responses, appdata) };
    let answer = match unsafe { responses.as_ref() } {
        None => None,
        Some(response) => {
        let text = response.resp;
        unsafe { libc::free(responses.cast()) };
        // Never Secret(null): its drop would read it
        if text.is_null() {
            None
        } else {
            Some(Secret(text))
        }
        }
    };
    if rc != PAM_SUCCESS {
        return Err(rc);
    }
    Ok(answer)
}

/// The line naming the factors, then the password prompt, as pam_unix words it
unsafe fn ask(conv: ConvFn, appdata: *mut c_void, cue: Option<&CStr>) -> (Prompt, Option<Secret>) {
    if let Some(text) = cue
        && unsafe { say(conv, appdata, PAM_TEXT_INFO, text) }.is_err()
    {
        return (Prompt::Failed, None);
    }
    let prompt = unsafe { CStr::from_ptr(crate::dgettext(c"Linux-PAM".as_ptr(), c"Password: ".as_ptr())) };
    match unsafe { say(conv, appdata, PAM_PROMPT_ECHO_OFF, prompt) } {
        Ok(Some(secret)) => (Prompt::Answered, Some(secret)),
        _ => (Prompt::Failed, None),
    }
}

/// The module's line in polkit-1, once `check` has found the image's own setup
pub unsafe fn authenticate(pamh: *mut PamHandle, flags: c_int, setup: &Setup) -> c_int {
    let mut item: *const c_void = null();
    if unsafe { pam_get_item(pamh, PAM_CONV, &mut item) } != PAM_SUCCESS {
        return PAM_CONV_ERR;
    }
    // None for a null item: the program's conversation is read only through `as_ref`
    let Some(conversation) = (unsafe { item.cast::<PamConv>().as_ref() }) else {
        return PAM_CONV_ERR;
    };
    let (Some(conv), appdata) = (conversation.conv, conversation.appdata_ptr) else {
        return PAM_CONV_ERR;
    };

    // Everything a child needs is made before the first fork
    let factors: Vec<(Factor, Vec<CString>)> = decide::factors(setup)
        .into_iter()
        .filter_map(|(factor, args)| {
            let args = args
                .iter()
                .map(|a| CString::new(a.as_str()).ok())
                .collect::<Option<Vec<_>>>()?;
            Some((factor, args))
        })
        .collect();
    let signals = if factors.is_empty() {
        None
    } else {
        unsafe { Signals::install() }
    };
    let mut children: Vec<Child> = Vec::new();
    if signals.is_some() {
        let asker = Asker {
            process: unsafe { libc::getpid() },
            thread: unsafe { libc::syscall(libc::SYS_gettid) } as libc::pid_t,
        };
        for (factor, args) in &factors {
            let others: Vec<c_int> = children.iter().map(|c| c.fd).collect();
            if let Some(c) = unsafe { spawn(pamh, flags, *factor, args, &others, asker) } {
                children.push(c);
            }
        }
        unsafe { settle(&mut children, SETTLE) };
    }

    let waiting = |factor: Factor| {
        children
            .iter()
            .any(|c| c.factor == factor && c.state == State::Waiting)
    };
    let (prompt, secret) = if children.iter().any(|c| c.state == State::Succeeded) {
        (Prompt::NotAsked, None)
    } else {
        let cue = decide::cue(waiting(Factor::Fingerprint), waiting(Factor::SecurityKey));
        unsafe { ask(conv, appdata, cue) }
    };
    let succeeded = unsafe { finish(&mut children) };
    if let Some(signals) = signals {
        unsafe { signals.restore() };
    }

    match decide::decide(succeeded, prompt) {
        Verdict::Success => PAM_SUCCESS,
        Verdict::CheckPassword => match secret {
            // libpam keeps its own copy; the conversation's is wiped when `secret` drops
            Some(secret) => match unsafe { pam_set_item(pamh, PAM_AUTHTOK, secret.0.cast()) } {
                PAM_SUCCESS => PAM_IGNORE,
                _ => PAM_SYSTEM_ERR,
            },
            None => PAM_CONV_ERR,
        },
        Verdict::ConversationFailed => PAM_CONV_ERR,
    }
}
