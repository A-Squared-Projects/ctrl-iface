// Each test binary compiles this module separately and uses a different part
// of it, so what one binary does not call is not dead.
#![allow(dead_code)]

//! A stand-in wpa_supplicant, shared by the test modules.
//!
//! It speaks over a real UNIX datagram socket rather than being a mock: the
//! framing is the part most likely to be wrong, and a mock would only assert
//! the implementation's own assumptions back at it.

use std::collections::HashMap;
use std::io;
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// How a fake answers one command: zero or more datagrams, in order.
///
/// More than one is how a test puts an unsolicited event *in front of* a
/// reply, which is the interleaving a single attached connection has to cope
/// with. Zero is silence, so the client times out.
#[derive(Clone)]
pub struct Answer(pub Vec<String>);

impl From<&str> for Answer {
    fn from(text: &str) -> Self {
        Answer(vec![text.to_owned()])
    }
}

impl From<Vec<&str>> for Answer {
    fn from(texts: Vec<&str>) -> Self {
        Answer(texts.into_iter().map(str::to_owned).collect())
    }
}

/// Silence - the fake receives the command and says nothing.
pub fn silence() -> Answer {
    Answer(Vec::new())
}

/// Build a reply table.
pub fn replies<A: Into<Answer>>(pairs: Vec<(&str, A)>) -> HashMap<String, Answer> {
    pairs
        .into_iter()
        .map(|(command, answer)| (command.to_owned(), answer.into()))
        .collect()
}

/// Shared state a test can inspect after the fact.
#[derive(Default)]
struct Shared {
    received: Vec<String>,
    client: Option<SocketAddr>,
}

/// A stand-in for wpa_supplicant: answers from a command->reply table and can
/// push unsolicited events at whoever last spoke to it.
pub struct FakeSupplicant {
    path: PathBuf,
    shared: Arc<Mutex<Shared>>,
    events: Sender<String>,
    thread: Option<JoinHandle<()>>,
    _dir: TempDir,
}

impl FakeSupplicant {
    /// Serve `replies` on a socket in a directory of this fake's own.
    pub fn new(ifname: &str, replies: HashMap<String, Answer>) -> io::Result<Self> {
        let dir = TempDir::new()?;
        let path = dir.path().join(ifname);
        let socket = UnixDatagram::bind(&path)?;
        socket.set_read_timeout(Some(Duration::from_millis(50)))?;

        let shared = Arc::new(Mutex::new(Shared::default()));
        let (events, inbox) = mpsc::channel();
        let thread = std::thread::spawn({
            let shared = Arc::clone(&shared);
            move || serve(socket, replies, shared, inbox)
        });

        Ok(FakeSupplicant {
            path,
            shared,
            events,
            thread: Some(thread),
            _dir: dir,
        })
    }

    /// The socket this fake is listening on.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Every command this fake has been sent, in order.
    pub fn received(&self) -> Vec<String> {
        self.shared.lock().unwrap().received.clone()
    }

    /// Restart, as wpa_supplicant does under a supervisor: the old socket goes
    /// and a new one is bound at the same path, which knows nothing of any
    /// client the old one had - its ATTACH included.
    #[allow(dead_code)]
    pub fn restart(&mut self, replies: HashMap<String, Answer>) -> io::Result<()> {
        let (dead, _) = mpsc::channel();
        let _ = std::mem::replace(&mut self.events, dead);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
        std::fs::remove_file(&self.path)?;
        let socket = UnixDatagram::bind(&self.path)?;
        socket.set_read_timeout(Some(Duration::from_millis(50)))?;
        self.shared = Arc::new(Mutex::new(Shared::default()));
        let (events, inbox) = mpsc::channel();
        self.events = events;
        self.thread = Some(std::thread::spawn({
            let shared = Arc::clone(&self.shared);
            move || serve(socket, replies, shared, inbox)
        }));
        Ok(())
    }

    /// Push an unsolicited event at the last client seen.
    pub fn send_event(&self, message: &str) {
        self.events
            .send(message.to_owned())
            .expect("fake still running");
    }
}

impl Drop for FakeSupplicant {
    fn drop(&mut self) {
        // Dropping the sender is the stop signal
        let (dead, _) = mpsc::channel();
        let _ = std::mem::replace(&mut self.events, dead);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn serve(
    socket: UnixDatagram,
    replies: HashMap<String, Answer>,
    shared: Arc<Mutex<Shared>>,
    inbox: Receiver<String>,
) {
    let mut buf = vec![0u8; 65536];
    loop {
        // Anything a test asked us to push goes out first, to whoever we last
        // heard from
        loop {
            match inbox.try_recv() {
                Ok(event) => {
                    let client = shared.lock().unwrap().client.clone();
                    if let Some(client) = client {
                        reply_to(&socket, event.as_bytes(), &client);
                    }
                }
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => return,
            }
        }

        let (len, client) = match socket.recv_from(&mut buf) {
            Ok(pair) => pair,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(_) => return,
        };

        let command = String::from_utf8_lossy(&buf[..len]).into_owned();
        {
            let mut shared = shared.lock().unwrap();
            shared.received.push(command.clone());
            shared.client = Some(client.clone());
        }

        match replies.get(&command) {
            Some(answer) => {
                for datagram in &answer.0 {
                    reply_to(&socket, datagram.as_bytes(), &client);
                }
            }
            // An unknown command gets the daemon's own answer for one
            None => reply_to(&socket, b"UNKNOWN COMMAND\n", &client),
        }
    }
}

/// Answer whoever sent us something - which may be an abstract address, since
/// that is what this crate binds on Linux.
fn reply_to(socket: &UnixDatagram, bytes: &[u8], client: &SocketAddr) {
    if let Some(path) = client.as_pathname() {
        let _ = socket.send_to(bytes, path);
        return;
    }
    #[cfg(target_os = "linux")]
    {
        let _ = socket.send_to_addr(bytes, client);
    }
}

/// A directory that removes itself, so the fakes do not need `tempfile`.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new() -> io::Result<Self> {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "ctrl-iface-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path)?;
        Ok(TempDir(path))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The timeout every test connects with: long enough that a slow machine
/// does not fail a test, short enough that a test meaning to time out does
/// so quickly.
pub const TIMEOUT: Duration = Duration::from_millis(500);

/// A blocking client on a fake's socket, and a buffer to read into.
pub fn connect(fake: &FakeSupplicant) -> (ctrl_iface::Client, ctrl_iface::Buf) {
    let client = ctrl_iface::Client::builder()
        .timeout(TIMEOUT)
        .open_path(fake.path())
        .expect("connect to the fake");
    (client, ctrl_iface::Buf::new())
}

/// The same socket, with hostapd's vocabulary over it.
pub fn connect_hostapd(fake: &FakeSupplicant) -> (ctrl_iface::Hostapd, ctrl_iface::Buf) {
    let (client, buf) = connect(fake);
    (ctrl_iface::Hostapd::from_client(client), buf)
}

/// The same socket, driven by tokio.
#[cfg(feature = "async")]
pub fn connect_async(fake: &FakeSupplicant) -> (ctrl_iface::AsyncClient, ctrl_iface::Buf) {
    let client = ctrl_iface::Client::builder()
        .timeout(TIMEOUT)
        .open_path_async(fake.path())
        .expect("connect to the fake");
    (client, ctrl_iface::Buf::new())
}
