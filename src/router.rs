//! اتصال SSH به روتر با ssh خود سیستم. فقط دستورهای خواندنی ثابت اجرا می‌شود.
use serde_json::{json, Value};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::{env, fs};

/// وقتی ssh برای گرفتن رمز همین برنامه را صدا می‌زند، رمز از این متغیر چاپ می‌شود تا در آرگومان‌ها دیده نشود.
pub const ASKPASS: &str = "AX3_PANEL_ASKPASS";

// kid و wifi با :parse جدا شده‌اند تا اگر روتری یکی را نداشت، بقیه خوانده شود.
const READ: &str = r#":put ("name|" . [/system identity get name]); :put ("version|" . [/system resource get version]); :put ("board|" . [/system resource get board-name]); :put ("uptime|" . [/system resource get uptime]); :put ("cpu|" . [/system resource get cpu-load]); :foreach i in=[/ip dhcp-server lease find where status="bound"] do={:put ("lease|" . [/ip dhcp-server lease get $i address] . "|" . [/ip dhcp-server lease get $i mac-address] . "|" . [/ip dhcp-server lease get $i host-name])}; :do {:local f [:parse ":foreach i in=[/ip kid-control device find] do={:put (\"kid|\" . [/ip kid-control device get \$i mac-address] . \"|\" . [/ip kid-control device get \$i bytes-down] . \"|\" . [/ip kid-control device get \$i bytes-up])}"]; $f} on-error={}; :do {:local f [:parse ":foreach i in=[/interface wifi registration-table find] do={:put (\"wifi|\" . [/interface wifi registration-table get \$i mac-address] . \"|\" . [:tostr [/interface wifi registration-table get \$i bytes]])}"]; $f} on-error={}"#;

fn run(cmd: &mut Command, input: &str) -> Result<Output, String> {
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()
        .map_err(|e| format!("برنامهٔ ssh اجرا نشد: {e}"))?;
    if let Some(mut i) = child.stdin.take() {
        let _ = i.write_all(input.as_bytes());
    }
    child.wait_with_output().map_err(|e| e.to_string())
}

/// کلید میزبان روتر به شکل یک خط known_hosts، همراه اثر انگشتش.
fn host_key(host: &str, port: &str) -> Result<(String, String), String> {
    let out = run(Command::new("ssh-keyscan").args(["-T", "4", "-t", "ed25519,rsa", "-p", port, "--", host]), "")?;
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let line = ["ssh-ed25519", "ssh-rsa"].iter()
        .find_map(|t| text.lines().find(|l| l.split(' ').nth(1) == Some(t)))
        .ok_or("SSH روتر روی این آدرس و پورت جواب نداد")?;
    let fp = run(Command::new("ssh-keygen").args(["-lf", "-"]), &format!("{line}\n"))?;
    let fp = String::from_utf8_lossy(&fp.stdout).split(' ').nth(1).unwrap_or("").to_string();
    if !fp.starts_with("SHA256:") {
        return Err("کلید روتر خوانده نشد".into());
    }
    Ok((line.to_string(), fp))
}

fn parse(text: &str) -> Value {
    let (mut info, mut devices, mut usage) = (json!({}), vec![], json!({}));
    for line in text.lines() {
        let mut p = line.trim().splitn(2, '|');
        let (Some(k), Some(v)) = (p.next(), p.next()) else { continue };
        if k == "lease" {
            let f: Vec<&str> = v.splitn(3, '|').collect();
            if f.len() == 3 && f[1].len() == 17 {
                devices.push(json!({"ip": f[0], "mac": f[1].to_ascii_uppercase(), "name": f[2]}));
            }
        } else if k == "kid" || k == "wifi" {
            // هر دو به ترتیب دانلود و آپلود دستگاه‌اند؛ bytes وای‌فای «tx,rx» از دید روتر است
            let f: Vec<&str> = v.split(['|', ',', ';']).collect();
            if let [mac, down, up] = f[..] {
                let mac = mac.to_ascii_uppercase();
                if let (17, Ok(down), Ok(up)) = (mac.len(), down.parse::<u64>(), up.parse::<u64>()) {
                    // Kid Control کامل‌تر است؛ وای‌فای فقط از آخرین اتصال می‌شمارد
                    if k == "kid" && down + up > 0 || usage[&mac].is_null() {
                        usage[&mac] = json!({"down": down, "up": up, "src": k});
                    } else if usage[&mac]["src"] == "kid" && usage[&mac]["down"] == 0 && usage[&mac]["up"] == 0 {
                        usage[&mac] = json!({"down": down, "up": up, "src": k});
                    }
                }
            }
        } else if matches!(k, "name" | "version" | "board" | "uptime" | "cpu") {
            info[k] = json!(v);
        }
    }
    info["devices"] = json!(devices);
    info["usage"] = usage;
    info
}

/// اگر کلید روتر هنوز تأیید نشده یا عوض شده، {"ask": اثر انگشت} برمی‌گرداند و وارد نمی‌شود.
pub fn connect(cfg: &Value, known: &Path, trust: &str) -> Result<Value, String> {
    let r = &cfg["router"];
    let get = |k: &str| r[k].as_str().filter(|x| !x.is_empty());
    let host = get("host").ok_or("اول آدرس روتر را در بخش «روتر» ذخیره کنید")?;
    let user = get("username").ok_or("اول نام کاربری روتر را ذخیره کنید")?;
    let port = r["port"].as_u64().unwrap_or(22).to_string();
    let (line, fp) = host_key(host, &port)?;
    let saved = fs::read_to_string(known).unwrap_or_default();
    if saved.trim() != line {
        if trust != fp {
            let same_host = saved.split(' ').next() == line.split(' ').next();
            return Ok(json!({"ask": fp, "changed": same_host}));
        }
        crate::write_file(known, format!("{line}\n").as_bytes()).map_err(|e| format!("کلید روتر ذخیره نشد: {e}"))?;
    }
    let mut c = Command::new("timeout");
    c.args(["20", "ssh", "-F", "/dev/null", "-T", "-p", &port, "-l", user, "-o", "StrictHostKeyChecking=yes",
        "-o", "GlobalKnownHostsFile=/dev/null", "-o", "ConnectTimeout=6"])
        .arg("-o").arg(format!("UserKnownHostsFile=\"{}\"", known.display()));
    if get("auth") == Some("password") {
        let pw = get("password").ok_or("رمز روتر ذخیره نشده است")?;
        c.args(["-o", "PubkeyAuthentication=no", "-o", "PreferredAuthentications=password,keyboard-interactive",
            "-o", "NumberOfPasswordPrompts=1"])
            .env("SSH_ASKPASS", env::current_exe().map_err(|e| e.to_string())?)
            .env("SSH_ASKPASS_REQUIRE", "force").env(ASKPASS, pw);
    } else {
        let path = get("key_path").ok_or("مسیر کلید SSH ذخیره نشده است")?;
        let path = match path.strip_prefix("~/") {
            Some(rest) => PathBuf::from(env::var_os("HOME").unwrap_or_default()).join(rest),
            None => PathBuf::from(path),
        };
        if !path.is_file() {
            return Err(format!("فایل کلید «{}» پیدا نشد", path.display()));
        }
        c.args(["-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "PreferredAuthentications=publickey", "-i"]).arg(path);
    }
    let out = run(c.arg("--").arg(host).arg(READ), "")?;
    let err = String::from_utf8_lossy(&out.stderr);
    if err.contains("Permission denied") || err.contains("Too many authentication") {
        return Err("روتر نام کاربری، رمز یا کلید را قبول نکرد".into());
    }
    let info = parse(&String::from_utf8_lossy(&out.stdout));
    if info["version"].is_null() {
        return Err(if out.status.success() {
            "وصل شد، ولی پاسخ شبیه RouterOS نبود".into()
        } else {
            format!("اتصال SSH ناموفق بود: {}", err.lines().last().unwrap_or("بدون پاسخ"))
        });
    }
    Ok(info)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_routeros_output() {
        let v = parse("name|home|x\r\nversion|7.20 (stable)\r\nnoise\r\nlease|10.0.0.5|aa:bb:cc:dd:ee:ff|my|tv\r\nlease|10.0.0.6|02:00:00:00:00:01|\r\n");
        assert_eq!((&v["name"], &v["version"]), (&json!("home|x"), &json!("7.20 (stable)")));
        assert_eq!(v["devices"][0], json!({"ip": "10.0.0.5", "mac": "AA:BB:CC:DD:EE:FF", "name": "my|tv"}));
        assert_eq!(v["devices"][1]["name"], "");
        let u = parse("kid|aa:bb:cc:dd:ee:ff|900|100\nkid|02:00:00:00:00:01|0|0\nkid||1|2\nwifi|AA:BB:CC:DD:EE:FF|5,6\nwifi|02:00:00:00:00:01|7;8\nwifi|02:00:00:00:00:02|x,1\n");
        assert_eq!(u["usage"], json!({"AA:BB:CC:DD:EE:FF": {"down": 900, "up": 100, "src": "kid"},
            "02:00:00:00:00:01": {"down": 7, "up": 8, "src": "wifi"}}));
    }
}
