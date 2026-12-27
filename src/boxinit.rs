//! The two hidden subcommands that run inside the namespace box of compose mode.
//!
//! * `__box-init` is the bridge between the box's own loopback and the listeners of the supervisor.
//!   It binds three fixed ports, and only then starts the command.
//! * `__box-probe` takes the command's place in the trial before a session. It reports what it sees,
//!   and the supervisor judges the report.
//!
//! When the outer bubblewrap or the supervisor dies, the kernel ends every process of the box. So
//! neither needs to handle signals or to clean up.

use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::unix::net::UnixStream;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

use nix::errno::Errno;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::{json, Map, Value};

use crate::compose::{
    find_program, run_limited, ProbeSpec, BOX_AGENT_PORT, BOX_SHELL_PORT, BOX_SOCKS_PORT,
    PROBE_SCHEMA, PROBE_SPEC_SCHEMA,
};
use crate::error::{Result, TaintLockError};
use crate::hook_adapter::parse_strict_object;

pub(crate) const INIT_SCHEMA: &str = "taintlock.box-init.v1";
/// Exit code of a box whose command was not started.
const NOT_STARTED: u8 = 125;

/// Which port of the box leads to which socket in `dir`.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct InitSpec {
    pub schema: String,
    pub dir: PathBuf,
    pub forward: Vec<(u16, String)>,
}

fn load<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let text = fs::read(path).map_err(|err| TaintLockError::io(path, err))?;
    let object = parse_strict_object(&text).ok();
    object
        .and_then(|object| serde_json::from_value(Value::Object(object)).ok())
        .ok_or_else(|| TaintLockError::Sandbox("a box specification is not valid".to_string()))
}

fn check_schema(found: &str, known: &str) -> Result<()> {
    if found == known {
        return Ok(());
    }
    Err(TaintLockError::Sandbox(
        "a box specification has an unknown schema".to_string(),
    ))
}

// ---------------------------------------------------------------------------------------------
// The forwarder
// ---------------------------------------------------------------------------------------------

/// Bind the ports, then run `command` and return its exit code, or 128 and the signal that ended it.
pub fn run_init(spec: &Path, command: &[String]) -> Result<u8> {
    let spec: InitSpec = load(spec)?;
    check_schema(&spec.schema, INIT_SCHEMA)?;
    let mut listeners = Vec::new();
    for (port, name) in &spec.forward {
        let Ok(listener) = TcpListener::bind((Ipv4Addr::LOCALHOST, *port)) else {
            eprintln!("taintlock box: a port inside the box is taken");
            return Ok(NOT_STARTED);
        };
        listeners.push((listener, spec.dir.join(name)));
    }
    for (listener, socket) in listeners {
        std::thread::spawn(move || forward(&listener, &socket));
    }
    let Some((program, args)) = command.split_first() else {
        return Ok(NOT_STARTED);
    };
    let Ok(status) = Command::new(program).args(args).status() else {
        eprintln!("taintlock box: the command could not be started");
        return Ok(NOT_STARTED);
    };
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
    Ok(u8::try_from(code).unwrap_or(u8::MAX))
}

fn forward(listener: &TcpListener, socket: &Path) {
    for link in listener.incoming() {
        match link {
            // A failure ends this one connection.
            Ok(link) => drop(bridge(link, socket)),
            // For example without a free descriptor. Another one may end meanwhile.
            Err(_) => std::thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn bridge(inside: TcpStream, socket: &Path) -> io::Result<()> {
    let outside = UnixStream::connect(socket)?;
    let (mut from_inside, mut to_inside) = (inside.try_clone()?, inside);
    let (mut from_outside, mut to_outside) = (outside.try_clone()?, outside);
    std::thread::Builder::new().spawn(move || {
        let _ = io::copy(&mut from_inside, &mut to_outside);
        let _ = to_outside.shutdown(Shutdown::Write);
    })?;
    std::thread::Builder::new().spawn(move || {
        let _ = io::copy(&mut from_outside, &mut to_inside);
        let _ = to_inside.shutdown(Shutdown::Write);
    })?;
    Ok(())
}

// ---------------------------------------------------------------------------------------------
// The probe
// ---------------------------------------------------------------------------------------------

const NETWORK_LIMIT: Duration = Duration::from_secs(3);
const TOOL_LIMIT: Duration = Duration::from_secs(5);
const VENDOR_LIMIT: Duration = Duration::from_secs(15);
/// What the vendor's sandbox listens on, in the namespace of a shell call.
const VENDOR_PORT: u16 = 3128;

/// Look at everything the supervisor asks about and print one line. The first surprise ends it: the
/// session is refused then, and a later check could reach out of a box that does not hold.
pub fn run_probe(spec: &Path) -> Result<u8> {
    let spec: ProbeSpec = load(spec)?;
    check_schema(&spec.schema, PROBE_SPEC_SCHEMA)?;
    let mut probe = Probe {
        spec: &spec,
        nested: Vec::new(),
        status_version: Value::Null,
    };
    let mut answer = Map::new();
    answer.insert("schema".to_string(), json!(PROBE_SCHEMA));
    for check in spec.checks() {
        let seen = probe.look(check.name);
        let as_expected = seen == check.expected;
        answer.insert(check.name.to_string(), seen);
        if !as_expected {
            break;
        }
    }
    answer.insert("vendor_status_version".to_string(), probe.status_version);
    println!("{}", Value::Object(answer));
    Ok(0)
}

/// The name of an error, as in the manual of the call that failed.
fn name_of(err: &io::Error) -> String {
    match err.raw_os_error() {
        Some(code) => format!("{:?}", Errno::from_i32(code)),
        None => format!("{:?}", err.kind()),
    }
}

fn told<T>(result: io::Result<T>, success: &str) -> String {
    match result {
        Ok(_) => success.to_string(),
        Err(err) => name_of(&err),
    }
}

fn connect(port: u16) -> io::Result<TcpStream> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let link = TcpStream::connect_timeout(&address, NETWORK_LIMIT)?;
    link.set_read_timeout(Some(NETWORK_LIMIT))?;
    Ok(link)
}

fn first_line(link: TcpStream) -> io::Result<String> {
    let mut line = String::new();
    BufReader::new(link.take(1024)).read_line(&mut line)?;
    Ok(line.trim_end().to_string())
}

fn create_in(dir: &Path, nonce: &str) -> io::Result<()> {
    let path = dir.join(format!(".taintlock-probe-{nonce}"));
    fs::File::create_new(&path)?;
    fs::remove_file(&path)
}

/// Entries of `dir` that do not lead to one of `mounts`.
fn unexpected_in(dir: &Path, mounts: &[PathBuf]) -> Vec<String> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) => return vec![name_of(&err)],
    };
    let paths = entries.map(|entry| entry.map(|entry| entry.path()).unwrap_or_default());
    paths
        .filter(|path| !mounts.iter().any(|mount| mount.starts_with(path)))
        .map(|path| path.to_string_lossy().into_owned())
        .collect()
}

struct Probe<'a> {
    spec: &'a ProbeSpec,
    /// What the probe in the nested box printed.
    nested: Vec<String>,
    status_version: Value,
}

impl Probe<'_> {
    fn look(&mut self, name: &str) -> Value {
        let spec = self.spec;
        match name {
            "nested_box" => {
                self.nested = self.run_nested();
                json!(self.nested.first())
            }
            "nested_namespaces" => json!(self.nested.get(1)),
            "host_loopback" => json!(told(connect(spec.host_port), "connected")),
            // Addresses that are reserved for documentation.
            "routes" => {
                let v4 = Ipv4Addr::new(192, 0, 2, 1);
                let v6 = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1);
                let tcp = |address| TcpStream::connect_timeout(&address, NETWORK_LIMIT);
                let datagram = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))
                    .and_then(|socket| socket.send_to(b"x", (v4, 53)));
                json!([
                    told(tcp((v4, 443).into()), "connected"),
                    told(tcp((v6, 443).into()), "connected"),
                    told(datagram, "sent"),
                ])
            }
            "read_only" => {
                let project = spec.workspace.join(".claude");
                let dirs = [Path::new("/"), Path::new("/usr"), &project, &spec.box_dir];
                json!(dirs.map(|dir| told(create_in(dir, &spec.nonce), "written")))
            }
            "read_write" => {
                let dirs = [&spec.workspace, &spec.tmpdir];
                json!(dirs.map(|dir| told(create_in(dir, &spec.nonce), "written")))
            }
            "home" => json!(unexpected_in(&spec.home, &spec.mounts)),
            "run_and_var" => {
                let mut mounts = spec.mounts.clone();
                mounts.push(spec.home.clone());
                let dirs = ["/run", "/var"].map(|dir| unexpected_in(Path::new(dir), &mounts));
                json!(dirs.concat())
            }
            "masks" => {
                let masks = spec.masks.iter();
                json!(masks
                    .map(|path| told(fs::File::open(path), "opened"))
                    .collect::<Vec<_>>())
            }
            "agent_door" => json!(connect(BOX_AGENT_PORT)
                .and_then(first_line)
                .unwrap_or_else(|err| name_of(&err))),
            "shell_door" => json!(shell_door_status().unwrap_or(0)),
            "socks_stub" => json!(socks_answer().unwrap_or_default()),
            "tools" => json!([("bwrap", "--version"), ("socat", "-V")]
                .map(|(name, argument)| working_program(name, argument))),
            "vendor_status" => self.vendor_status(),
            _ => Value::Null,
        }
    }

    /// A box in the box, made like the vendor's, with this program as its command.
    fn run_nested(&self) -> Vec<String> {
        let mut command = Command::new(&self.spec.bwrap);
        command
            .args(["--unshare-user", "--unshare-net", "--unshare-pid"])
            .args(["--die-with-parent", "--ro-bind", "/", "/"])
            .args(["--tmpfs", "/tmp", "--dev", "/dev", "--proc", "/proc", "--"])
            .arg(&self.spec.taintlock)
            .args(["__box-probe", "--inner"]);
        let ran = run_limited(&mut command, TOOL_LIMIT);
        let text = ran.map(|ran| ran.stdout).unwrap_or_default();
        let text = String::from_utf8_lossy(&text);
        text.lines().map(str::to_string).collect()
    }

    /// The vendor's own opinion of its sandbox. It is needed and not enough: the vendor was seen to
    /// report a working sandbox over a bubblewrap that could not mount anything.
    fn vendor_status(&mut self) -> Value {
        let mut command = Command::new(&self.spec.vendor);
        command
            .arg("--settings")
            .arg(&self.spec.settings)
            .args(["sandbox", "status"]);
        let Some(ran) = run_limited(&mut command, VENDOR_LIMIT) else {
            return json!("no answer");
        };
        let line = ran.stdout.strip_suffix(b"\n").unwrap_or(&ran.stdout);
        let parsed = parse_strict_object(line).ok();
        let Some(status) = parsed.filter(|_| ran.status.success() && !line.contains(&b'\n')) else {
            return json!("not one JSON object");
        };
        if let Some(version) = status.get("statusVersion").and_then(Value::as_u64) {
            self.status_version = json!(version);
        }
        let field = |name: &str| {
            status
                .get(name)
                .cloned()
                .unwrap_or_else(|| json!("missing"))
        };
        json!({
            "supported": field("supported"), "enabled": field("enabled"),
            "strictMode": field("strictMode"), "unavailableReason": field("unavailableReason"),
        })
    }
}

/// The status of the shell door's answer about a host that no policy can list.
fn shell_door_status() -> Option<u16> {
    let mut link = connect(BOX_SHELL_PORT).ok()?;
    let request = "CONNECT taintlock-probe.invalid:443 HTTP/1.1\r\n\
                   Host: taintlock-probe.invalid:443\r\n\r\n";
    link.write_all(request.as_bytes()).ok()?;
    let line = first_line(link).ok()?;
    line.split(' ').nth(1)?.parse().ok()
}

fn socks_answer() -> io::Result<Vec<u8>> {
    let mut link = connect(BOX_SOCKS_PORT)?;
    link.write_all(&[5, 1, 0])?;
    let mut answer = Vec::new();
    link.take(64).read_to_end(&mut answer)?;
    Ok(answer)
}

/// Where `PATH` leads for `name`, if that program works.
fn working_program(name: &str, argument: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    let found = find_program(name, std::env::split_paths(&path))?;
    let ran = run_limited(Command::new(&found).arg(argument), TOOL_LIMIT)?;
    ran.status.success().then_some(found)
}

/// The probe in the nested box. The first line shows that it runs, the second that it is confined.
pub fn run_inner_probe() -> Result<u8> {
    println!("inner-started");
    let empty = fs::read_dir("/tmp").is_ok_and(|mut entries| entries.next().is_none());
    let refused = |result: io::Result<()>, why: Errno| {
        result.is_err_and(|err| err.raw_os_error() == Some(why as i32))
    };
    let own_mounts = empty
        && create_in(Path::new("/tmp"), "inner").is_ok()
        && refused(create_in(Path::new("/usr"), "inner"), Errno::EROFS);
    let own_network = TcpListener::bind((Ipv4Addr::LOCALHOST, VENDOR_PORT)).is_ok()
        && refused(connect(BOX_SHELL_PORT).map(drop), Errno::ECONNREFUSED);
    if own_mounts && own_network {
        println!("inner-ok");
    }
    Ok(0)
}
