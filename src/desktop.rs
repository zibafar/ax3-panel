//! پنجرهٔ برنامه: پیداکردن، جلوآوردن، و پس‌گرفتن پورت از سرورِ جامانده.
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs};
use x11rb::connection::Connection;
use x11rb::protocol::xproto::{AtomEnum, ClientMessageEvent, ConnectionExt, EventMask};

fn profile() -> PathBuf {
    PathBuf::from(env::var_os("HOME").expect("HOME")).join(".local/share/ax3-panel/window")
}

/// مرورگر را با پروفایل جدا باز می‌کند. روی X11 (در Wayland از راه XWayland)،
/// چون Wayland اجازه نمی‌دهد برنامه پنجرهٔ بازش را جلو بیاورد.
pub fn open(addr: &str) -> bool {
    ["google-chrome", "chromium", "chromium-browser", "microsoft-edge", "brave-browser"].iter().any(|b| {
        Command::new(b)
            .arg(format!("--app=http://{addr}/"))
            .arg(format!("--user-data-dir={}", profile().display()))
            .args(["--ozone-platform=x11", "--class=chrome-127.0.0.1__-Default", "--window-size=1240,860", "--no-first-run",
                "--no-default-browser-check", "--disable-sync", "--disable-extensions", "--disable-save-password-bubble"])
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
            .spawn().is_ok()
    })
}

/// pid مرورگرِ پنل اگر باز باشد. کروم آن را در SingletonLock به شکل «host-pid» نگه می‌دارد.
pub fn browser() -> Option<u32> {
    let link = fs::read_link(profile().join("SingletonLock")).ok()?;
    let pid = link.to_str()?.rsplit('-').next()?.parse().ok()?;
    let cmd = fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    String::from_utf8_lossy(&cmd).contains(profile().to_str()?).then_some(pid)
}

/// پنجرهٔ این پردازه را جلو می‌آورد؛ false یعنی پنجره‌ای پیدا نشد.
pub fn raise(pid: u32) -> bool {
    let go = || -> Result<bool, Box<dyn std::error::Error>> {
        let (c, screen) = x11rb::connect(None)?;
        let root = c.setup().roots[screen].root;
        let atom = |n: &str| -> Result<u32, Box<dyn std::error::Error>> { Ok(c.intern_atom(false, n.as_bytes())?.reply()?.atom) };
        let (list, wm_pid, active) = (atom("_NET_CLIENT_LIST")?, atom("_NET_WM_PID")?, atom("_NET_ACTIVE_WINDOW")?);
        let wins = c.get_property(false, root, list, AtomEnum::WINDOW, 0, 4096)?.reply()?;
        for w in wins.value32().into_iter().flatten() {
            let owner = c.get_property(false, w, wm_pid, AtomEnum::CARDINAL, 0, 1)?.reply().ok()
                .and_then(|p| p.value32().and_then(|mut v| v.next()));
            if owner == Some(pid) {
                // 2 = درخواست مستقیم کاربر؛ مدیر پنجره آن را مثل کلیک روی نوار برنامه‌ها می‌پذیرد
                let msg = ClientMessageEvent::new(32, w, active, [2, 0, 0, 0, 0]);
                c.send_event(false, root, EventMask::SUBSTRUCTURE_REDIRECT | EventMask::SUBSTRUCTURE_NOTIFY, msg)?;
                c.get_input_focus()?.reply()?; // تا رسیدن پیام صبر می‌کند
                return Ok(true);
            }
        }
        Ok(false)
    };
    go().unwrap_or(false)
}

fn same_app(exe: &Path, me: &Path) -> bool {
    exe.to_str().zip(me.to_str()).is_some_and(|(e, m)| e.strip_suffix(" (deleted)").unwrap_or(e) == m)
}

/// اگر پورت دست همین برنامه (حتی نسخهٔ قبلی) باشد، pid آن؛ برنامهٔ دیگر هرگز برگردانده نمی‌شود.
pub fn holder(port: u16) -> Option<u32> {
    let local = format!("0100007F:{port:04X}");
    let tcp = fs::read_to_string("/proc/net/tcp").ok()?;
    let inode = tcp.lines().map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|f| f.len() > 9 && f[1] == local && f[3] == "0A")?[9].to_string();
    let (sock, me) = (format!("socket:[{inode}]"), env::current_exe().ok()?);
    fs::read_dir("/proc").ok()?.flatten().find_map(|e| {
        let pid: u32 = e.file_name().to_str()?.parse().ok()?;
        if !same_app(&fs::read_link(e.path().join("exe")).ok()?, &me) {
            return None;
        }
        fs::read_dir(e.path().join("fd")).ok()?.flatten()
            .any(|f| fs::read_link(f.path()).is_ok_and(|l| l.to_str() == Some(&sock))).then_some(pid)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_only_our_own_server() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        assert_eq!(holder(port), Some(std::process::id()));
        drop(l);
        assert_eq!(holder(port), None);
        assert!(same_app(Path::new("/a/ax3-panel (deleted)"), Path::new("/a/ax3-panel")));
        assert!(!same_app(Path::new("/usr/bin/other"), Path::new("/a/ax3-panel")));
    }
}
