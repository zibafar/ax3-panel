//! پنل محلی اطلاعات روتر، در پنجرهٔ خودش. با --server فقط سرور اجرا می‌شود. فقط کانفیگ را ذخیره می‌کند؛ چیزی روی شبکه اعمال نمی‌شود.
mod auth;
mod config;
mod desktop;
mod router;

use auth::Auth;

use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, UdpSocket};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};
use tiny_http::{Header, Method, Request, Response, Server};

const MAX_BODY: u64 = 4 * 1024 * 1024;
type Reply = (u16, Value);

fn load(path: &Path) -> Result<Value, String> {
    let raw = match fs::read(path) {
        Ok(r) => r,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            // پیش‌فرض‌های خصوصی این خانه، بیرون از مخزن کد؛ اگر نبود، نمونهٔ عمومی
            return Ok(fs::read(path.with_file_name("seed.json")).ok()
                .and_then(|r| serde_json::from_slice(&r).ok()).filter(|c: &Value| c["router"].is_object())
                .map_or_else(config::seed, config::upgrade));
        }
        Err(e) => return Err(format!("کانفیگ خوانده نشد: {e}")),
    };
    serde_json::from_slice(&raw).ok().filter(|c: &Value| c["router"].is_object()).map(config::upgrade)
        .ok_or_else(|| "فایل کانفیگ خراب یا از نسخهٔ دیگری است".into())
}

fn store(path: &Path, cfg: &Value) -> io::Result<()> {
    if path.exists() {
        fs::copy(path, path.with_extension("json.bak"))?; // مجوز 0600 را هم کپی می‌کند
    }
    write_private(path, cfg)
}

/// نوشتن اتمی با مجوز فقط همین کاربر.
fn write_private(path: &Path, cfg: &Value) -> io::Result<()> {
    write_file(path, &serde_json::to_vec_pretty(cfg)?)
}

fn write_file(path: &Path, data: &[u8]) -> io::Result<()> {
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let tmp = path.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let mut f = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(tmp, path)
}

/// دستگاه‌های شبکهٔ فعلی این کامپیوتر: یک بستهٔ خالی به هر آدرس، بعد خواندن جدول ARP خود سیستم.
// ponytail: فقط همان /24 و بدون نام دستگاه؛ بعد از اتصال ax3 فهرست DHCP روتر جای این را می‌گیرد
fn scan() -> Result<Value, String> {
    let hex = |h: &str| u32::from_str_radix(h, 16).ok().map(|n| Ipv4Addr::from(n.swap_bytes()));
    let table = fs::read_to_string("/proc/net/route").map_err(|e| e.to_string())?;
    let (iface, gw) = table.lines().skip(1).map(|l| l.split_whitespace().collect::<Vec<_>>())
        .find(|c| c.len() > 2 && c[1] == "00000000" && c[2] != "00000000")
        .and_then(|c| Some((c[0].to_string(), hex(c[2])?))).ok_or("شبکهٔ خانه پیدا نشد")?;
    if !gw.is_private() {
        return Err("این کامپیوتر الان به شبکهٔ خانه وصل نیست".into());
    }
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    let [a, b, c, _] = gw.octets();
    for i in 1..255 {
        let _ = sock.send_to(&[0], (Ipv4Addr::new(a, b, c, i), 9));
    }
    std::thread::sleep(Duration::from_millis(1500));
    let arp = fs::read_to_string("/proc/net/arp").map_err(|e| e.to_string())?;
    let found: Vec<Value> = arp.lines().skip(1).map(|l| l.split_whitespace().collect::<Vec<_>>())
        .filter(|c| c.len() == 6 && c[2] == "0x2" && c[5] == iface && c[0] != gw.to_string())
        .map(|c| json!({"ip": c[0], "mac": c[3].to_ascii_uppercase()})).collect();
    Ok(json!(found))
}

fn body(req: &mut Request) -> Result<Value, String> {
    let mut raw = vec![];
    req.as_reader().take(MAX_BODY + 1).read_to_end(&mut raw).map_err(|e| e.to_string())?;
    if raw.len() as u64 > MAX_BODY {
        return Err("حجم درخواست زیاد است".into());
    }
    serde_json::from_slice(&raw).map_err(|_| "درخواست معتبر نیست".into())
}

fn save(req: &mut Request, path: &Path) -> Result<Reply, String> {
    let new = body(req)?;
    let old = load(path)?;
    if new["rev"] != old["rev"] {
        return Ok((409, json!({"error": "کانفیگ در صفحهٔ دیگری تغییر کرده است؛ صفحه را تازه کنید"})));
    }
    let cfg = config::validate(&new, &old)?;
    store(path, &cfg).map_err(|e| format!("فایل نوشته نشد: {e}"))?;
    Ok((200, config::public(&cfg)))
}

fn header<'a>(req: &'a Request, name: &'static str) -> Option<&'a str> {
    req.headers().iter().find(|h| h.field.equiv(name)).map(|h| h.value.as_str())
}

fn api(req: &mut Request, path: &Path, auth: &mut Auth) -> Result<Reply, String> {
    let url = req.url().to_string();
    // توکن در سرآیند است، نه کوکی؛ کوکی به همهٔ برنامه‌های دیگر روی 127.0.0.1 هم فرستاده می‌شد
    let token = header(req, "X-Session").map(str::to_string);
    let post = req.method() == &Method::Post && header(req, "Content-Type") == Some("application/json");
    if post && url == "/api/login" {
        let q = body(req)?;
        return Ok((200, auth.login(q["password"].as_str().unwrap_or(""))?));
    }
    if !auth.valid(token.as_deref()) {
        return Ok((401, json!({"error": "وارد پنل شوید"})));
    }
    match (req.method(), url.as_str()) {
        (Method::Get, "/api/schema") => Ok((200, config::schema())),
        (Method::Get, "/api/config") => Ok((200, config::public(&load(path)?))),
        (Method::Get, "/api/session") => Ok((200, json!({"default": auth.is_default()}))),
        (Method::Post, p) if post => match p {
            "/api/logout" => {
                auth.logout(token.as_deref());
                Ok((200, json!({})))
            }
            "/api/password" => {
                let q = body(req)?;
                Ok((200, auth.change(q["old"].as_str().unwrap_or(""), q["new"].as_str().unwrap_or(""))?))
            }
            "/api/config" => save(req, path),
            "/api/reveal" => {
                let q = body(req)?;
                let value = config::reveal(&load(path)?, q["id"].as_str().unwrap_or(""), q["key"].as_str().unwrap_or(""))?;
                Ok((200, json!({"value": value})))
            }
            "/api/export" => {
                let (ext, text) = config::export(&load(path)?, body(req)?["id"].as_str().unwrap_or(""))?;
                Ok((200, json!({"ext": ext, "text": text})))
            }
            "/api/scan" => Ok((200, scan()?)),
            "/api/router" => {
                let q = body(req)?;
                let known = path.with_file_name("known_hosts");
                Ok((200, router::connect(&load(path)?, &known, q["trust"].as_str().unwrap_or(""))?))
            }
            // کانفیگ ذخیره‌نشدهٔ صفحه را می‌سنجد تا نتیجه پیش از ذخیره دیده شود
            "/api/test" => {
                let q = body(req)?;
                let get = |k: &str| q[k].as_str().unwrap_or("").to_string();
                let cfg = config::validate(&q["config"], &load(path)?)?;
                Ok((200, config::decide(&cfg, &get("host"), &get("device"), &get("policy"))?))
            }
            _ => Ok((404, json!({"error": "پیدا نشد"}))),
        },
        _ => Ok((404, json!({"error": "پیدا نشد"}))),
    }
}

fn handle(mut req: Request, path: &Path, hosts: &[String; 2], auth: &mut Auth) {
    // جلوگیری از DNS rebinding و درخواست سایت‌های دیگر
    let local = header(&req, "Host").is_some_and(|h| hosts.iter().any(|x| x == h))
        && header(&req, "Origin").is_none_or(|o| hosts.iter().any(|x| o.strip_prefix("http://") == Some(x)));
    let (code, body, kind): (u16, Vec<u8>, &str) = if !local {
        (403, b"forbidden".to_vec(), "text/plain")
    } else if req.url() == "/" {
        (200, include_bytes!("../index.html").to_vec(), "text/html")
    } else if req.url() == "/icon.svg" {
        (200, include_bytes!("../icon.svg").to_vec(), "image/svg+xml")
    } else if req.url() == "/vazirmatn.woff2" {
        (200, include_bytes!("../font/Vazirmatn.woff2").to_vec(), "font/woff2")
    } else {
        let (c, v) = api(&mut req, path, auth).unwrap_or_else(|e| (400, json!({"error": e})));
        (c, v.to_string().into_bytes(), "application/json")
    };
    let mut res = Response::from_data(body).with_status_code(code);
    for (k, v) in [
        ("Content-Type", format!("{kind}; charset=utf-8").as_str()),
        ("Cache-Control", "no-store"),
        ("X-Content-Type-Options", "nosniff"),
        ("Referrer-Policy", "no-referrer"),
        ("Content-Security-Policy", "default-src 'none'; img-src 'self'; font-src 'self'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"),
    ] {
        res.add_header(Header::from_bytes(k, v).expect("static header"));
    }
    let _ = req.respond(res);
}

/// پورت را می‌گیرد. اگر پنل از قبل اجراست: پنجره‌اش را جلو می‌آورد (None)،
/// یا اگر فقط سرورِ بی‌پنجره‌ای مانده، آن را می‌بندد و جایش را می‌گیرد.
fn bind(addr: &str, port: u16, app: bool) -> Result<Option<Server>, String> {
    let mut last = match Server::http(addr) {
        Ok(s) => return Ok(Some(s)),
        Err(e) => e.to_string(),
    };
    let Some(pid) = desktop::holder(port).filter(|_| app) else { return Err(last) };
    if let Some(b) = desktop::browser() {
        if !desktop::raise(b) {
            desktop::open(addr);
        }
        return Ok(None);
    }
    let _ = Command::new("kill").arg(pid.to_string()).status();
    for _ in 0..30 {
        std::thread::sleep(Duration::from_millis(100));
        match Server::http(addr) {
            Ok(s) => return Ok(Some(s)),
            Err(e) => last = e.to_string(),
        }
    }
    Err(last)
}

fn main() {
    if let Ok(password) = std::env::var(router::ASKPASS) {
        println!("{password}");
        return;
    }
    let app = std::env::args().nth(1).as_deref() != Some("--server");
    let port: u16 = std::env::var("AX3_PANEL_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8790);
    let path = std::env::var_os("AX3_PANEL_CONFIG").map(PathBuf::from).unwrap_or_else(|| {
        PathBuf::from(std::env::var_os("HOME").expect("HOME")).join(".config/ax3-panel/config.json")
    });
    let addr = format!("127.0.0.1:{port}");
    let server = match bind(&addr, port, app) {
        Ok(Some(s)) => s,
        Ok(None) => return,
        Err(e) => {
            if app {
                let text = format!("برنامهٔ دیگری پورت {port} را گرفته است.");
                let _ = Command::new("notify-send").args(["پنل روتر", &text]).status();
            }
            eprintln!("پنل روی {addr} اجرا نشد: {e}");
            std::process::exit(1);
        }
    };
    let hosts = [addr.clone(), format!("localhost:{port}")];
    println!("http://{addr}   config: {}", path.display());
    if app {
        // پنجره‌ای که از قبل باز مانده جلو می‌آید تا تغییرات ذخیره‌نشده‌اش نپرد
        if desktop::browser().is_some_and(desktop::raise) || desktop::open(&addr) {
            std::thread::spawn(|| {
                let start = Instant::now();
                while desktop::browser().is_none() {
                    if start.elapsed() > Duration::from_secs(30) {
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(200));
                }
                while desktop::browser().is_some() {
                    std::thread::sleep(Duration::from_millis(500));
                }
                std::process::exit(0);
            });
        } else {
            let _ = Command::new("xdg-open").arg(format!("http://{addr}/")).spawn();
        }
    }
    // ponytail: تک‌درخواستی و بدون HTTPS، چون فقط روی 127.0.0.1 است؛ پیش از بازکردن روی LAN هر دو لازم است
    let mut auth = Auth::new(path.with_file_name("auth.json"));
    for req in server.incoming_requests() {
        handle(req, &path, &hosts, &mut auth);
    }
}
