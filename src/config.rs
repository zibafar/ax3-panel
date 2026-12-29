//! اعتبارسنجی، نمایش بدون رمز، و تصمیم مسیر. همهٔ فرم‌ها از schema.json می‌آیند.
use ipnet::{IpNet, Ipv4Net};
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr};

type Obj = Map<String, Value>;
type Res<T> = Result<T, String>;

const PRIVATE: [&str; 6] = [
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "169.254.0.0/16", "100.64.0.0/10",
];

pub fn schema() -> Value {
    serde_json::from_str(include_str!("../schema.json")).expect("schema.json")
}
pub fn seed() -> Value {
    serde_json::from_str(include_str!("../seed.json")).expect("seed.json")
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}
fn arr(v: &Value) -> &[Value] {
    v.as_array().map_or(&[], |a| a)
}
fn is_secret(f: &Value) -> bool {
    matches!(s(f, "type"), "secret" | "file")
}
/// موردهای یک بخش، چه تکی باشد چه فهرستی.
fn items<'a>(cfg: &'a Value, sec: &Value) -> Vec<&'a Value> {
    let v = &cfg[s(sec, "id")];
    if s(sec, "kind") == "one" { vec![v] } else { arr(v).iter().collect() }
}
fn visible(f: &Value, item: &Obj) -> bool {
    f["when"].as_object().is_none_or(|w| {
        w.iter().all(|(k, allowed)| item.get(k).is_some_and(|x| arr(allowed).contains(x)))
    })
}

fn domain(raw: &str) -> Res<String> {
    let d = raw.trim().trim_matches('.').to_ascii_lowercase();
    let label = |p: &str| {
        !p.is_empty() && p.len() <= 63 && !p.starts_with('-') && !p.ends_with('-')
            && p.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    };
    let numeric = d.bytes().all(|b| b.is_ascii_digit() || b == b'.');
    if d.len() > 253 || numeric || !d.split('.').all(label) {
        return Err(format!("دامنهٔ «{raw}» معتبر نیست"));
    }
    Ok(d)
}
fn network(raw: &str) -> Res<String> {
    let r = raw.trim().to_ascii_lowercase();
    if r == "geoip:private" {
        return Ok(r);
    }
    if let Ok(ip) = r.parse::<IpAddr>() {
        return Ok(ip.to_string());
    }
    let n = r.parse::<IpNet>().map_err(|_| format!("IP یا شبکهٔ «{raw}» معتبر نیست"))?.trunc();
    Ok(if n.prefix_len() == n.max_prefix_len() { n.addr().to_string() } else { n.to_string() })
}
fn to_net(rule: &str) -> Option<IpNet> {
    rule.parse::<IpNet>().ok().or_else(|| rule.parse::<IpAddr>().ok().map(IpNet::from))
}
/// کلید WireGuard: ۳۲ بایت در base64 استاندارد.
fn wgkey(t: &str) -> bool {
    let b = t.as_bytes();
    b.len() == 44 && b[43] == b'=' && b"AEIMQUYcgkosw048".contains(&b[42])
        && b[..42].iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/'))
}
/// کانفیگ نسخهٔ قبلی پنل را کامل می‌کند تا بخش‌های تازه چیزی را از بین نبرند.
pub fn upgrade(mut cfg: Value) -> Value {
    let seed = seed();
    for sec in arr(&schema()) {
        let id = s(sec, "id");
        if cfg[id].is_null() {
            cfg[id] = seed[id].clone();
        }
    }
    let vpn_ids: Vec<Value> = arr(&cfg["vpns"]).iter().map(|v| v["id"].clone()).collect();
    for n in cfg["networks"].as_array_mut().into_iter().flatten() {
        if n["mode"].is_null() {
            // پیش از این نسخه، فهرست همهٔ VPNها برای همه اعمال می‌شد؛ مهمان و ناشناس دیگر آن را نمی‌گیرند
            n["mode"] = json!("open");
            if n["id"] != "guest" {
                n["vpns"] = json!(vpn_ids);
            }
        }
        if n["route"].is_null() {
            let known = arr(&seed["networks"]).iter().find(|x| x["id"] == n["id"]).map(|x| x["route"].clone());
            n["route"] = known.unwrap_or(json!("direct"));
        }
    }
    // کاربر نمونه ممکن است به شبکه‌ای اشاره کند که قبلاً حذف شده است
    let nets: Vec<Value> = arr(&cfg["networks"]).iter().map(|n| n["id"].clone()).collect();
    for p in cfg["wgpeers"].as_array_mut().into_iter().flatten() {
        if let Some(a) = p.get_mut("access").and_then(Value::as_array_mut) {
            a.retain(|x| nets.contains(x));
        }
    }
    for v in cfg["vpns"].as_array_mut().into_iter().flatten() {
        if v["type"] == "wireguard" && v["conf"].is_string() && v["wg_input"].is_null() {
            v["wg_input"] = json!("file");
        }
    }
    cfg
}
fn time(t: &str) -> bool {
    let b = t.as_bytes();
    t.is_ascii() && b.len() == 5 && b[2] == b':'
        && t[..2].parse::<u8>().is_ok_and(|h| h < 24) && t[3..].parse::<u8>().is_ok_and(|m| m < 60)
}

/// یک مقدار را طبق نوع فیلد بررسی و یکدست می‌کند؛ None یعنی خالی.
fn clean(f: &Value, v: &Value, at: &str) -> Res<Option<Value>> {
    let kind = s(f, "type");
    let bad = || format!("{at}: مقدار «{}» معتبر نیست", s(f, "label"));
    if v.is_null() || v.as_str().is_some_and(|x| x.trim().is_empty()) {
        return Ok(None);
    }
    let options = || arr(&f["options"]).iter().map(|o| &o[0]);
    match kind {
        "bool" => return v.as_bool().map(|b| Some(json!(b))).ok_or_else(bad),
        "int" => {
            let n = v.as_i64().or_else(|| v.as_str()?.trim().parse().ok()).ok_or_else(bad)?;
            if n < f["min"].as_i64().unwrap_or(i64::MIN) || n > f["max"].as_i64().unwrap_or(i64::MAX) {
                return Err(bad());
            }
            return Ok(Some(json!(n)));
        }
        "domains" | "ips" | "ids" | "checks" | "refs" => {
            let list = v.as_array().filter(|a| a.len() <= 5000).ok_or_else(bad)?;
            let mut out: Vec<Value> = vec![];
            for x in list {
                let x = x.as_str().ok_or_else(bad)?;
                let y = match kind {
                    "domains" => json!(domain(x).map_err(|e| format!("{at}: {e}"))?),
                    "ips" => json!(network(x).map_err(|e| format!("{at}: {e}"))?),
                    "ids" => json!(x.parse::<u64>().map_err(|_| bad())?.to_string()),
                    "checks" => options().find(|o| *o == x).cloned().ok_or_else(bad)?,
                    _ => json!(x),
                };
                if !out.contains(&y) {
                    out.push(y);
                }
            }
            return Ok(if out.is_empty() { None } else { Some(json!(out)) });
        }
        _ => {}
    }
    let t = v.as_str().ok_or_else(bad)?;
    let long = matches!(kind, "file" | "longtext");
    let max = if kind == "file" { 500_000 } else if long { 20_000 } else { 4096 };
    if t.len() > max || t.chars().any(|c| c.is_control() && !(long && matches!(c, '\n' | '\r' | '\t'))) {
        return Err(bad());
    }
    if f["wgkey"] == true || kind == "wgkey" {
        return if wgkey(t.trim()) { Ok(Some(json!(t.trim()))) } else { Err(bad()) };
    }
    if is_secret(f) {
        // رمز دست‌نخورده می‌ماند؛ فاصلهٔ اول و آخر ممکن است بخشی از آن باشد
        let n = t.chars().count() as u64;
        if n < f["min"].as_u64().unwrap_or(0) || n > f["max"].as_u64().unwrap_or(u64::MAX) {
            return Err(format!("{at}: طول «{}» درست نیست", s(f, "label")));
        }
        if !f["line"].is_null() && !t.lines().any(|l| l.trim_start().starts_with(s(f, "line"))) {
            return Err(format!("{at}: «{}» از نوع درست نیست", s(f, "label")));
        }
        return Ok(Some(json!(t)));
    }
    let t = t.trim();
    let out = match kind {
        "text" if t.chars().count() <= 200 => t.to_string(),
        "longtext" | "ref" => t.to_string(),
        "select" if options().any(|o| o == t) => t.to_string(),
        "ip" => t.parse::<Ipv4Addr>().map_err(|_| bad())?.to_string(),
        "cidr" if t.contains('/') => t.parse::<Ipv4Net>().map_err(|_| bad())?.to_string(),
        "host" => t.parse::<IpAddr>().map(|i| i.to_string()).or_else(|_| domain(t)).map_err(|_| bad())?,
        "id" => t.parse::<i64>().map_err(|_| bad())?.to_string(),
        "time" if time(t) => t.to_string(),
        "mac" => {
            let m = t.to_ascii_uppercase().replace('-', ":");
            let ok = m.split(':').count() == 6
                && m.split(':').all(|p| p.len() == 2 && p.bytes().all(|b| b.is_ascii_hexdigit()));
            if !ok {
                return Err(bad());
            }
            m
        }
        _ => return Err(bad()),
    };
    Ok(Some(json!(out)))
}

/// ورودی مرورگر را می‌سنجد. رمزی که فرستاده نشده یا {"saved":true} است از کانفیگ قبلی می‌آید؛ null یعنی پاک شود.
pub fn validate(new: &Value, old: &Value) -> Res<Value> {
    let schema = schema();
    let mut out = json!({"rev": old["rev"].as_u64().unwrap_or(0) + 1});
    for sec in arr(&schema) {
        let (sid, title, one) = (s(sec, "id"), s(sec, "title"), s(sec, "kind") == "one");
        if !(if one { new[sid].is_object() } else { new[sid].as_array().is_some_and(|a| a.len() <= 500) }) {
            return Err(format!("بخش «{title}» معتبر نیست"));
        }
        let (mut ids, mut names, mut list) = (HashSet::new(), HashSet::new(), vec![]);
        for item in items(new, sec) {
            let id = if one { sid } else { s(item, "id") };
            let id_ok = (1..=40).contains(&id.len())
                && id.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
            if !id_ok || matches!(id, "direct" | "block") || !ids.insert(id.to_string()) {
                return Err(format!("{title}: شناسه معتبر یا یکتا نیست"));
            }
            let name = s(item, "name").trim();
            if !one && (name.is_empty() || !names.insert(name.to_string())) {
                return Err(format!("{title}: هر مورد باید نام یکتا داشته باشد"));
            }
            let at = if one { title.to_string() } else { format!("{title}، {name}") };
            let prev = items(old, sec).into_iter().find(|o| one || s(o, "id") == id);
            let mut o = Obj::from_iter([("id".to_string(), json!(id))]);
            for f in arr(&sec["fields"]) {
                if !visible(f, &o) {
                    continue;
                }
                let k = s(f, "k");
                let given = item.get(k);
                let value = if is_secret(f) && given.is_none_or(|g| g.is_object() || g == "") {
                    // با عوض‌شدن نوع، رمز نوع قبلی منتقل نمی‌شود
                    prev.filter(|p| f["when"].as_object().is_none_or(|w| w.keys().all(|x| Some(&p[x]) == o.get(x))))
                        .map(|p| p[k].clone()).filter(|x| !x.is_null())
                } else {
                    clean(f, given.unwrap_or(&Value::Null), &at)?
                };
                if let Some(x) = value {
                    o.insert(k.to_string(), x);
                }
            }
            list.push(Value::Object(o));
        }
        out[sid] = if one { list.remove(0) } else { json!(list) };
    }
    check_refs(&out, &schema)?;
    check_conflicts(&out)?;
    Ok(out)
}

fn check_refs(cfg: &Value, schema: &Value) -> Res<()> {
    for sec in arr(schema) {
        for f in arr(&sec["fields"]).iter().filter(|f| matches!(s(f, "type"), "ref" | "refs")) {
            for item in items(cfg, sec) {
                let v = &item[s(f, "k")];
                let used = if v.is_string() { std::slice::from_ref(v) } else { arr(v) };
                for x in used {
                    if !arr(&f["extra"]).contains(x) && !arr(&cfg[s(f, "ref")]).iter().any(|t| t["id"] == *x) {
                        return Err(format!("{} {}: «{}» دیگر وجود ندارد", s(sec, "title"), s(item, "name"), s(f, "label")));
                    }
                }
            }
        }
    }
    Ok(())
}

fn targets(cfg: &Value) -> Vec<(&str, &str, &Value)> {
    let mut t = vec![("direct", "مستقیم", &cfg["routing"])];
    t.extend(arr(&cfg["vpns"]).iter().map(|v| (s(v, "id"), s(v, "name"), v)));
    t
}

fn check_conflicts(cfg: &Value) -> Res<()> {
    let mut seen = HashMap::new();
    for (_, name, src) in targets(cfg) {
        for r in arr(&src["domains"]).iter().chain(arr(&src["ips"])) {
            if let Some(other) = seen.insert(r.as_str(), name) {
                return Err(format!("«{}» هم در «{other}» و هم در «{name}» آمده است", r.as_str().unwrap_or("")));
            }
        }
    }
    for (sec, keys, what) in [
        ("wans", &["port"][..], "پورت روتر"), ("networks", &["vlan"], "شمارهٔ VLAN"), ("devices", &["mac"], "MAC"),
        ("devices", &["ip"], "IP"),
        ("wgpeers", &["ip"], "IP"), ("wgpeers", &["public"], "کلید عمومی"), ("forwards", &["proto", "port"], "پورت بیرونی"),
    ] {
        let mut used = HashSet::new();
        for i in arr(&cfg[sec]) {
            let v: Vec<_> = keys.iter().map(|k| i[*k].to_string()).collect();
            if !v.contains(&"null".to_string()) && !used.insert(v) {
                return Err(format!("{what} در «{}» تکراری است", s(i, "name")));
            }
        }
    }
    for n in arr(&cfg["networks"]) {
        for (a, b) in [("block_lists", "allow_lists"), ("block_domains", "allow_domains")] {
            if arr(&n[a]).iter().any(|x| arr(&n[b]).contains(x)) {
                return Err(format!("پالیسی «{}»: یک مورد هم بسته و هم مجاز است", s(n, "name")));
            }
        }
        if n["from"].is_null() != n["to"].is_null() {
            return Err(format!("«{}»: هر دو ساعت شروع و پایان را بنویسید", s(n, "name")));
        }
    }
    let mut tunnel = cfg["wireguard"].clone();
    tunnel["name"] = json!("وایرگارد خانه");
    let nets: Vec<(&Value, Ipv4Net)> = arr(&cfg["networks"]).iter().chain([&tunnel])
        .filter_map(|n| Some((n, s(n, "subnet").parse().ok()?))).collect();
    for (i, (a, x)) in nets.iter().enumerate() {
        for (b, y) in &nets[i + 1..] {
            if x.contains(&y.network()) || y.contains(&x.network()) {
                return Err(format!("محدودهٔ آدرس «{}» و «{}» روی هم افتاده است", s(a, "name"), s(b, "name")));
            }
        }
    }
    if let Ok(net) = s(&tunnel, "subnet").parse::<Ipv4Net>() {
        for p in arr(&cfg["wgpeers"]) {
            if s(p, "ip").parse::<Ipv4Addr>().is_ok_and(|ip| !net.contains(&ip) || ip == net.addr()) {
                return Err(format!("IP کاربر وایرگارد «{}» باید در شبکهٔ {} و غیر از IP سرور باشد", s(p, "name"), net.trunc()));
            }
        }
    }
    for d in arr(&cfg["devices"]) {
        let (Ok(ip), Some((n, net))) =
            (s(d, "ip").parse::<Ipv4Addr>(), nets.iter().find(|(n, _)| n["id"] == d["network"])) else { continue };
        if !net.contains(&ip) || ip == net.network() || ip == net.broadcast() {
            return Err(format!("IP «{}» در محدودهٔ پالیسی «{}» نیست", s(d, "name"), s(n, "name")));
        }
    }
    Ok(())
}

/// نسخهٔ مرورگر: رمزها حذف و فیلدهای جاافتاده در _missing اضافه می‌شوند.
pub fn public(cfg: &Value) -> Value {
    let mut out = cfg.clone();
    for sec in arr(&schema()) {
        let v = &mut out[s(sec, "id")];
        let list: Vec<&mut Value> =
            if let Value::Array(a) = v { a.iter_mut().collect() } else { vec![v] };
        for item in list {
            let Some(o) = item.as_object_mut() else { continue };
            let off = o.get("enabled") == Some(&json!(false)); // مورد خاموش «ناقص» حساب نمی‌شود
            let missing: Vec<_> = arr(&sec["fields"]).iter()
                .filter(|f| !off && f["required"] == true && visible(f, o) && !o.contains_key(s(f, "k")))
                .map(|f| f["label"].clone()).collect();
            for f in arr(&sec["fields"]).iter().filter(|f| is_secret(f)) {
                if let Some(x) = o.get_mut(s(f, "k")) {
                    *x = json!({"saved": true});
                }
            }
            o.insert("_missing".into(), json!(missing));
        }
    }
    out
}

/// دقیق‌ترین قانون منطبق در یک فهرست، با امتیاز دقتش.
fn best<'a>(rules: &'a Value, name: &str, ip: Option<IpAddr>) -> Option<(i32, &'a str)> {
    arr(rules).iter().filter_map(Value::as_str).filter_map(|rule| {
        let score = match ip {
            Some(ip) if rule == "geoip:private" => PRIVATE.iter()
                .any(|n| n.parse::<IpNet>().is_ok_and(|n| n.contains(&ip))).then_some(0),
            Some(ip) => to_net(rule).filter(|n| n.contains(&ip)).map(|n| 1 + n.prefix_len() as i32),
            None => (name == rule || name.ends_with(&format!(".{rule}"))).then_some(rule.len() as i32),
        };
        score.map(|x| (x, rule))
    }).max_by_key(|x| x.0)
}

/// ترتیب: اینترنت پالیسی، باز یا بسته بودن سایت، بعد مسیر. دستگاه ناشناس پالیسی وای‌فای را می‌گیرد.
/// در هر مرحله قانون دقیق‌تر برنده است و در تساوی، «بسته» مقدم است.
pub fn decide(cfg: &Value, host: &str, device: &str, policy: &str) -> Res<Value> {
    let h = host.trim().to_ascii_lowercase();
    let h = h.split_once("://").map_or(h.as_str(), |x| x.1);
    let h = h.split(['/', '?', '#']).next().unwrap_or("");
    let h = if h.matches(':').count() == 1 { h.split(':').next().unwrap_or("") } else { h };
    let ip = h.parse::<IpAddr>().ok();
    let name = if ip.is_none() { domain(h)? } else { String::new() };
    let known = arr(&cfg["devices"]).iter().find(|d| d["id"] == device);
    let pid = match known {
        _ if !policy.is_empty() => policy,
        Some(d) => s(d, "network"),
        None => s(&cfg["wifi"][0], "network"),
    };
    let p = arr(&cfg["networks"]).iter().find(|n| n["id"] == pid).ok_or("برای این دستگاه پالیسی انتخاب نشده است")?;
    let answer = |target: &str, why: &str, rule: Option<&str>, from: &str| {
        Ok(json!({"target": target, "why": why, "rule": rule, "from": from, "policy": p["name"]}))
    };
    if p["internet"] != true {
        return answer("block", "internet", None, "");
    }
    // قانون‌های خود پالیسی و گروه‌هایی که انتخاب کرده؛ فقط دامنه دارند
    let site = |kind: &str| {
        let own = std::iter::once(("", &p[format!("{kind}_domains")]));
        let groups = arr(&cfg["lists"]).iter()
            .filter(|l| arr(&p[format!("{kind}_lists")]).contains(&l["id"])).map(|l| (s(l, "name"), &l["domains"]));
        own.chain(groups).filter_map(|(from, r)| best(r, &name, ip).map(|b| (b.0, b.1, from))).max_by_key(|x| x.0)
    };
    let (blocked, allowed) = (site("block"), site("allow"));
    if let Some((score, rule, from)) = blocked {
        if allowed.is_none_or(|a| a.0 <= score) {
            return answer("block", "blocked", Some(rule), from);
        }
    }
    if p["mode"] == "only" && allowed.is_none() {
        return answer("block", "not_allowed", None, "");
    }
    let key = if ip.is_some() { "ips" } else { "domains" };
    let route = targets(cfg).into_iter().filter(|(id, ..)| *id == "direct" || arr(&p["vpns"]).iter().any(|v| v == id))
        .filter_map(|(id, _, src)| best(&src[key], &name, ip).map(|b| (b.0, id, b.1))).max_by_key(|x| x.0);
    match route {
        Some((_, id, rule)) => answer(id, "list", Some(rule), ""),
        None => answer(p["route"].as_str().unwrap_or("block"), "default", None, ""),
    }
}

/// رمز ذخیره‌شدهٔ یک VPN برای نمایش؛ بقیهٔ رمزهای پنل از این راه بیرون نمی‌آیند.
pub fn reveal(cfg: &Value, id: &str, key: &str) -> Res<String> {
    let secret = arr(&schema()).iter().filter(|x| x["id"] == "vpns").flat_map(|x| arr(&x["fields"]))
        .any(|f| f["k"] == key && f["type"] == "secret");
    arr(&cfg["vpns"]).iter().find(|v| secret && v["id"] == id).and_then(|v| v[key].as_str())
        .map(str::to_string).ok_or_else(|| "رمزی ذخیره نشده است".into())
}

/// کانفیگ یک VPN: (پسوند، متن). فایل‌های واردشده دست‌نخورده برمی‌گردند.
pub fn export(cfg: &Value, id: &str) -> Res<(&'static str, String)> {
    let v = arr(&cfg["vpns"]).iter().find(|v| v["id"] == id).ok_or("اول این VPN را ذخیره کنید")?;
    let need = |k: &str| v[k].as_str().filter(|x| !x.is_empty()).ok_or("اطلاعات این VPN کامل نیست");
    Ok(match s(v, "type") {
        "openvpn" => ("ovpn", need("ovpn")?.into()),
        "wireguard" if v["wg_input"] == "manual" => {
            let psk = v["wg_psk"].as_str().filter(|x| !x.is_empty()).map(|k| format!("PresharedKey = {k}\n")).unwrap_or_default();
            let port = v["wg_port"].as_u64().ok_or("اطلاعات این VPN کامل نیست")?;
            ("conf", format!("[Interface]\nPrivateKey = {}\nAddress = {}\n\n[Peer]\nPublicKey = {}\n{psk}Endpoint = {}:{port}\nAllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n",
                need("wg_private")?, need("wg_address")?, need("wg_public")?, need("wg_endpoint")?))
        }
        "wireguard" => ("conf", need("conf")?.into()),
        "xray" => ("txt", format!("{}\n", need("link")?)),
        "l2tp" => ("txt", format!("Type: L2TP/IPsec\nServer: {}\nUsername: {}\nPassword: {}\nIPsec PSK: {}\n",
            need("server")?, need("username")?, need("password")?, need("psk")?)),
        _ => return Err("نوع این VPN انتخاب نشده است".into()),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn saved() -> Value {
        let mut c = seed();
        c["vpns"][0]["server"] = json!("vpn.example.com");
        c["vpns"][0]["username"] = json!("u");
        c["vpns"][0]["password"] = json!(" S3CRET-A ");
        c["vpns"][0]["psk"] = json!("S3CRET-B");
        c["vpns"][0]["domains"] = json!([".erp.example.ir"]);
        c["vpns"][0]["ips"] = json!(["10.20.0.0/16"]);
        c["telegram"]["token"] = json!("S3CRET-C");
        validate(&c, &seed()).unwrap()
    }

    #[test]
    fn secrets_never_leave_and_survive_edits() {
        let a = saved();
        let p = public(&a);
        assert!(!p.to_string().contains("S3CRET"));
        assert_eq!(p["vpns"][0]["_missing"], json!([]));
        assert_eq!(p["vpns"][1]["_missing"], json!(["فایل ovpn"]));
        assert_eq!(public(&seed())["vpns"][0]["_missing"].as_array().unwrap().len(), 4);
        let b = validate(&p, &a).unwrap();
        assert_eq!(b["vpns"][0]["password"], " S3CRET-A ");
        assert_eq!(b["telegram"]["token"], "S3CRET-C");
        let key = "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=";
        let mut w = p.clone();
        w["wireguard"]["private"] = json!(key);
        let w = validate(&w, &a).unwrap();
        let mut off = public(&w);
        off["wireguard"]["enabled"] = json!(false);
        let off = validate(&off, &w).unwrap();
        assert_eq!(off["wireguard"]["private"], key);
        assert_eq!(public(&off)["wireguard"]["_missing"], json!([]));
        let mut p2 = p.clone();
        p2["vpns"][0]["psk"] = Value::Null;
        assert!(validate(&p2, &a).unwrap()["vpns"][0].get("psk").is_none());
        let mut p3 = p.clone();
        p3["vpns"][0]["type"] = json!("openvpn");
        assert!(!validate(&p3, &a).unwrap()["vpns"].to_string().contains("S3CRET"));
    }

    #[test]
    fn routes() {
        let c = saved();
        for (host, dev, want) in [
            ("https://my.shad.ir/x", "lgtv", "direct"), ("x.erp.example.ir", "ubuntu", "company"),
            ("www.filimo.com:443", "lgtv", "direct"), ("notfilimo.com", "lgtv", "xray"),
            ("youtube.com", "lgtv", "xray"), ("youtube.com", "none", "direct"), ("10.20.3.4", "ubuntu", "company"), ("10.20.3.4", "lgtv", "direct"),
            ("10.21.3.4", "lgtv", "direct"), ("203.0.113.5", "lgtv", "direct"), ("8.8.8.8", "lgtv", "xray"),
        ] {
            assert_eq!(decide(&c, host, dev, "").unwrap()["target"], want, "{host}");
        }
        assert!(decide(&c, "a b", "lgtv", "").is_err());
        assert_eq!(decide(&c, "youtube.com", "none", "").unwrap()["policy"], "مهمان");
        let mut off = c.clone();
        off["networks"][1]["internet"] = json!(false);
        assert_eq!(decide(&off, "filimo.com", "none", "").unwrap()["target"], "block");
    }

    #[test]
    fn site_rules_per_policy() {
        let mut c = saved();
        let i = arr(&c["networks"]).iter().position(|n| n["id"] == "kid").unwrap();
        c["networks"][i]["block_lists"] = json!(["video", "games"]);
        c["networks"][i]["block_domains"] = json!(["google.com", "ads.shad.ir"]);
        c["networks"][i]["allow_domains"] = json!(["classroom.google.com"]);
        let c = validate(&public(&c), &c).unwrap();
        let go = |c: &Value, h: &str, p: &str| {
            let r = decide(c, h, "", p).unwrap();
            format!("{} {}", s(&r, "target"), s(&r, "why"))
        };
        assert_eq!(go(&c, "m.youtube.com", "kid"), "block blocked");
        assert_eq!(go(&c, "m.youtube.com", "home"), "direct default");
        assert_eq!(go(&c, "www.google.com", "kid"), "block blocked");
        assert_eq!(go(&c, "x.classroom.google.com", "kid"), "direct default");
        assert_eq!(go(&c, "my.shad.ir", "kid"), "direct list");
        let mut only = c.clone();
        only["networks"][i]["mode"] = json!("only");
        only["networks"][i]["allow_lists"] = json!(["school"]);
        assert_eq!(go(&only, "my.shad.ir", "kid"), "direct list");
        assert_eq!(go(&only, "ads.shad.ir", "kid"), "block blocked");
        assert_eq!(go(&only, "filimo.com", "kid"), "block not_allowed");
        assert_eq!(go(&only, "8.8.8.8", "kid"), "block not_allowed");
        // VPN شرکت فقط برای پالیسی‌هایی که انتخابش کرده‌اند
        assert_eq!(go(&c, "x.erp.example.ir", "home"), "company list");
        assert_eq!(go(&c, "x.erp.example.ir", "guest"), "direct list");
        only["networks"][i]["block_lists"] = json!(["school"]);
        assert!(validate(&public(&only), &c).is_err());
    }

    #[test]
    fn upgrades_old_config() {
        let mut old = saved();
        for k in ["wireguard", "wgpeers", "dns", "devices", "forwards"] {
            old[k] = Value::Null;
        }
        old["devices"] = json!([]);
        old["forwards"] = json!([]);
        old["networks"] = json!([]);
        old["wifi"] = json!([]);
        old["networks"] = json!([{"id": "tv", "name": "t", "subnet": "10.1.1.0/24", "vlan": 9, "internet": true}]);
        old["vpns"][1] = json!({"id": "openvpn1", "name": "wg", "type": "wireguard", "conf": "[Interface]\nS3CRET"});
        let up = upgrade(old);
        let kept = validate(&public(&up), &up).unwrap();
        assert_eq!(kept["vpns"][1]["conf"], "[Interface]\nS3CRET");
        assert_eq!(kept["vpns"][0]["psk"], "S3CRET-B");
        assert_eq!(kept["wireguard"]["port"], 51820);
        assert_eq!(kept["networks"][0]["route"], "xray");
        assert_eq!(kept["networks"][0]["vpns"].as_array().unwrap().len(), 3);
    }

    #[test]
    fn rejects_bad_input() {
        let a = saved();
        let bad = |edit: &dyn Fn(&mut Value)| {
            let mut p = public(&a);
            edit(&mut p);
            assert!(validate(&p, &a).is_err());
        };
        bad(&|p| p["vpns"][1]["domains"] = json!(["filimo.com"]));
        bad(&|p| p["vpns"][1]["ovpn"] = json!("hello"));
        bad(&|p| p["vpns"][1]["name"] = json!("Company"));
        bad(&|p| { p["vpns"].as_array_mut().unwrap().pop(); });
        bad(&|p| p["networks"][1]["subnet"] = json!("10.77.30.128/25"));
        bad(&|p| p["devices"][1]["ip"] = json!("10.77.10.9"));
        bad(&|p| { p["devices"][0]["mac"] = json!("02:00:00:00:00:01"); p["devices"][1]["mac"] = json!("02-00-00-00-00-01") });
        bad(&|p| p["wifi"][0]["password"] = json!("short"));
        bad(&|p| p["forwards"][1]["port"] = json!(80));
        bad(&|p| p["telegram"]["users"] = json!(["abc"]));
        bad(&|p| p["router"]["host"] = json!("a; reboot"));
        bad(&|p| p["router"] = json!([]));
        bad(&|p| p["wgpeers"] = json!([{"id": "p", "name": "p", "ip": "10.50.0.1", "public": "QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE="}]));
        bad(&|p| p["wgpeers"] = json!([{"id": "p", "name": "p", "ip": "10.50.0.2", "public": "abc"}]));
        bad(&|p| p["wireguard"]["private"] = json!("abc"));
        bad(&|p| p["wireguard"]["subnet"] = json!("10.77.10.1/24"));
    }

    #[test]
    fn reveals_and_exports_vpns_only() {
        let c = json!({"router": {"password": "R"}, "wifi": [{"id": "w", "password": "W"}], "vpns": [
            {"id": "a", "type": "l2tp", "server": "h", "username": "u", "password": "p1", "psk": "k"},
            {"id": "b", "type": "openvpn", "ovpn": "client\r\nremote x 1\r\n", "password": "p2"},
            {"id": "c", "type": "wireguard", "wg_input": "manual", "wg_private": "PR", "wg_public": "PU", "wg_address": "10.8.0.2/32", "wg_endpoint": "e", "wg_port": 51820},
            {"id": "d", "type": "xray"}]});
        assert_eq!(reveal(&c, "a", "password").unwrap(), "p1");
        for (id, k) in [("w", "password"), ("a", "username"), ("b", "ovpn"), ("d", "link"), ("zz", "password")] {
            assert!(reveal(&c, id, k).is_err());
        }
        assert_eq!(export(&c, "b").unwrap(), ("ovpn", "client\r\nremote x 1\r\n".into()));
        assert!(export(&c, "a").unwrap().1.contains("Password: p1\nIPsec PSK: k\n"));
        let wg = export(&c, "c").unwrap().1;
        assert!(wg.contains("Endpoint = e:51820\n") && !wg.contains("Preshared"));
        assert!(export(&c, "d").is_err() && export(&c, "w").is_err());
    }
}
