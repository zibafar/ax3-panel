//! ورود به پنل. رمز فقط به‌صورت هش Argon2 ذخیره می‌شود و نشست‌ها فقط در حافظه‌اند.
use argon2::password_hash::rand_core::{OsRng, RngCore};
use argon2::password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString};
use argon2::Argon2;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use std::{fs, io};

const DEFAULT: &str = "123";
const MAX_FAILS: u32 = 5;
const LOCK: Duration = Duration::from_secs(30);

pub struct Auth {
    path: PathBuf,
    sessions: HashSet<String>,
    fails: u32,
    locked: Option<Instant>,
}

impl Auth {
    pub fn new(path: PathBuf) -> Self {
        Auth { path, sessions: HashSet::new(), fails: 0, locked: None }
    }
    pub fn valid(&self, token: Option<&str>) -> bool {
        token.is_some_and(|t| self.sessions.contains(t))
    }
    /// None یعنی هنوز رمز پیش‌فرض است. فایل خراب خطا می‌دهد، نه بازگشت به پیش‌فرض.
    fn hash(&self) -> Result<Option<String>, String> {
        match fs::read(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(format!("فایل رمز پنل خوانده نشد: {e}")),
            Ok(raw) => serde_json::from_slice::<Value>(&raw).ok().and_then(|v| Some(v["hash"].as_str()?.to_string()))
                .map(Some).ok_or_else(|| "فایل رمز پنل خراب است".into()),
        }
    }
    pub fn is_default(&self) -> bool {
        matches!(self.hash(), Ok(None))
    }
    fn check(&mut self, password: &str) -> Result<(), String> {
        if let Some(t) = self.locked {
            if t.elapsed() < LOCK {
                return Err(format!("چند بار رمز اشتباه وارد شد؛ {} ثانیهٔ دیگر امتحان کنید", (LOCK - t.elapsed()).as_secs() + 1));
            }
            self.locked = None;
        }
        let ok = match self.hash()? {
            None => password == DEFAULT,
            Some(h) => PasswordHash::new(&h)
                .is_ok_and(|h| Argon2::default().verify_password(password.as_bytes(), &h).is_ok()),
        };
        if ok {
            self.fails = 0;
            return Ok(());
        }
        self.fails += 1;
        if self.fails >= MAX_FAILS {
            self.fails = 0;
            self.locked = Some(Instant::now());
        }
        Err("رمز اشتباه است".into())
    }
    fn session(&mut self) -> Value {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        let token: String = raw.iter().map(|b| format!("{b:02x}")).collect();
        self.sessions.insert(token.clone());
        json!({"token": token, "default": self.is_default()})
    }
    pub fn login(&mut self, password: &str) -> Result<Value, String> {
        self.check(password)?;
        Ok(self.session())
    }
    pub fn logout(&mut self, token: Option<&str>) {
        if let Some(t) = token {
            self.sessions.remove(t);
        }
    }
    /// رمز را عوض و همهٔ نشست‌های قبلی را باطل می‌کند.
    pub fn change(&mut self, old: &str, new: &str) -> Result<Value, String> {
        self.check(old)?;
        if !(8..=200).contains(&new.chars().count()) {
            return Err("رمز جدید باید دست‌کم ۸ نویسه باشد".into());
        }
        let hash = Argon2::default().hash_password(new.as_bytes(), &SaltString::generate(&mut OsRng))
            .map_err(|e| e.to_string())?.to_string();
        crate::write_private(&self.path, &json!({"hash": hash})).map_err(|e| format!("رمز ذخیره نشد: {e}"))?;
        self.sessions.clear();
        Ok(self.session())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_lifecycle() {
        let dir = std::env::temp_dir().join(format!("ax3-auth-{}", std::process::id()));
        let path = dir.join("auth.json");
        let mut a = Auth::new(path.clone());
        assert!(a.is_default() && a.login("124").is_err());
        let t = a.login("123").unwrap()["token"].as_str().unwrap().to_string();
        assert!(a.valid(Some(&t)) && !a.valid(None) && !a.valid(Some("")));
        assert!(a.change("123", "short").is_err() && a.change("no", "long-enough").is_err());
        let t2 = a.change("123", "long-enough").unwrap()["token"].as_str().unwrap().to_string();
        assert!(!a.valid(Some(&t)) && a.valid(Some(&t2)) && !a.is_default());
        assert!(!fs::read_to_string(&path).unwrap().contains("long-enough"));
        let mut b = Auth::new(path.clone());
        assert!(b.login("123").is_err() && b.login("long-enough").is_ok());
        for _ in 0..MAX_FAILS {
            assert!(b.login("x").is_err());
        }
        assert!(b.login("long-enough").is_err()); // قفل موقت
        fs::write(&path, "{").unwrap();
        assert!(Auth::new(path).login("123").is_err());
        fs::remove_dir_all(dir).unwrap();
    }
}
