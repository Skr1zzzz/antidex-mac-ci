//! The OS credential store (Windows Credential Manager / macOS Keychain) behind three calls. Unit tests get an
//! in-memory map instead: `cargo test` never reads, writes or leaves behind entries in the developer's real store.

pub use backend::{delete, get, set};

#[cfg(not(test))]
mod backend {
    fn entry(service: &str, user: &str) -> Result<keyring::Entry, String> {
        keyring::Entry::new(service, user).map_err(|e| format!("хранилище паролей системы: {e}"))
    }

    /// The saved value, `None` when there is none.
    pub fn get(service: &str, user: &str) -> Result<Option<String>, String> {
        match entry(service, user)?.get_password() {
            Ok(value) => Ok(Some(value)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(format!("хранилище паролей системы: {e}")),
        }
    }

    pub fn set(service: &str, user: &str, value: &str) -> Result<(), String> {
        entry(service, user)?.set_password(value).map_err(|e| format!("хранилище паролей системы: {e}"))
    }

    /// Removing an entry that is not there is not an error.
    pub fn delete(service: &str, user: &str) -> Result<(), String> {
        match entry(service, user)?.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(format!("хранилище паролей системы: {e}")),
        }
    }
}

#[cfg(test)]
mod backend {
    use std::collections::HashMap;
    use std::sync::{LazyLock, Mutex};

    static STORE: LazyLock<Mutex<HashMap<(String, String), String>>> = LazyLock::new(Default::default);

    fn key(service: &str, user: &str) -> (String, String) {
        (service.to_owned(), user.to_owned())
    }

    pub fn get(service: &str, user: &str) -> Result<Option<String>, String> {
        Ok(STORE.lock().unwrap().get(&key(service, user)).cloned())
    }

    pub fn set(service: &str, user: &str, value: &str) -> Result<(), String> {
        STORE.lock().unwrap().insert(key(service, user), value.to_owned());
        Ok(())
    }

    pub fn delete(service: &str, user: &str) -> Result<(), String> {
        STORE.lock().unwrap().remove(&key(service, user));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn values_are_kept_per_service_and_user() {
        let service = format!("app.anonclient.test.{}", uuid::Uuid::new_v4());
        assert_eq!(super::get(&service, "a").unwrap(), None);
        super::set(&service, "a", "one").unwrap();
        super::set(&service, "b", "two").unwrap();
        assert_eq!(super::get(&service, "a").unwrap().as_deref(), Some("one"));
        super::delete(&service, "a").unwrap();
        super::delete(&service, "a").unwrap();
        assert_eq!(super::get(&service, "a").unwrap(), None);
        assert_eq!(super::get(&service, "b").unwrap().as_deref(), Some("two"));
        super::delete(&service, "b").unwrap();
    }
}
