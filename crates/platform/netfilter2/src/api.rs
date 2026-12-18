use crate::sys::{self, NF_EventHandler, NF_RULE};
use std::{
    ffi::CStr,
    fmt,
    marker::PhantomData,
    path::Path,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Load(String),
    InvalidPath,
    AlreadyAttached,
    TooManyRules,
    UnsupportedDriverType(u32),
    Status { operation: &'static str, code: i32 },
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Load(message) => f.write_str(message),
            Self::InvalidPath => f.write_str("NetFilter API path must be absolute"),
            Self::AlreadyAttached => f.write_str("NetFilter interception session is already attached"),
            Self::TooManyRules => f.write_str("NetFilter rule count exceeds limit"),
            Self::UnsupportedDriverType(code) => {
                write!(f, "incompatible NetFilter driver type (expected WFP driver, got {code})")
            }
            Self::Status { operation, code } => write!(f, "{operation}: NetFilter status {code}"),
        }
    }
}
impl std::error::Error for Error {}

fn check(code: i32, operation: &'static str) -> Result<(), Error> {
    if code == sys::NF_STATUS_SUCCESS {
        Ok(())
    } else {
        Err(Error::Status { operation, code })
    }
}

static ATTACHED: AtomicBool = AtomicBool::new(false);
struct Lease;
impl Lease {
    fn acquire() -> Result<Self, Error> {
        ATTACHED
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map(|_| Self)
            .map_err(|_| Error::AlreadyAttached)
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        ATTACHED.store(false, Ordering::Release);
    }
}

/// Owns the DLL; raw entry points remain available for callbacks and packet injection.
pub struct Api {
    raw: sys::dynamic::Api,
}
impl Api {
    pub fn load(path: &Path) -> Result<Self, Error> {
        if !path.is_absolute() {
            return Err(Error::InvalidPath);
        }
        sys::dynamic::Api::load(path)
            .map(|raw| Self { raw })
            .map_err(Error::Load)
    }

    pub fn raw(&self) -> &sys::dynamic::Api {
        &self.raw
    }

    pub fn process_path(&self, pid: u32) -> Option<String> {
        let mut path = vec![0u16; 32768];
        if unsafe { (self.raw.process_name)(pid, path.as_mut_ptr(), path.len() as u32) } == 0
            && unsafe { (self.raw.process_name_w)(pid, path.as_mut_ptr(), path.len() as u32) } == 0
        {
            return None;
        }
        let length = path.iter().position(|&c| c == 0)?;
        (length != 0).then(|| String::from_utf16_lossy(&path[..length]))
    }

    /// Attaches to the SDK's process-wide driver session.
    ///
    /// # Safety
    /// Callbacks must be valid on SDK threads and must not unwind. Their external state
    /// must remain alive until Driver is dropped. Do not initialize/free the SDK through
    /// raw entry points while this attachment exists, or drop Driver from a callback.
    pub unsafe fn attach(
        self: &Arc<Self>,
        name: &CStr,
        handler: NF_EventHandler,
        threads: u32,
        flags: u32,
    ) -> Result<Driver, Error> {
        let lease = Lease::acquire()?;
        let mut handler = Box::new(handler);
        unsafe { (self.raw.options)(threads, flags) };
        check(
            unsafe { (self.raw.init)(name.as_ptr(), &mut *handler) },
            "connect to NetFilter driver",
        )?;
        let driver_type = unsafe { (self.raw.driver_type)() };
        if driver_type != sys::DT_WFP {
            unsafe { (self.raw.free)() };
            return Err(Error::UnsupportedDriverType(driver_type));
        }
        Ok(Driver {
            api: self.clone(),
            _handler: handler,
            _lease: lease,
            _owner_thread: PhantomData,
        })
    }

    /// Lightweight smoke probe: attach without auto-registration, confirm WFP driver type,
    /// issue an empty `set_rules_ex`, and cleanly detach.
    pub fn probe(path: &Path, driver_name: &CStr) -> Result<(), Error> {
        let api = Arc::new(Self::load(path)?);
        let driver = unsafe {
            api.attach(
                driver_name,
                NF_EventHandler::default(),
                1,
                sys::NFF_DISABLE_AUTO_REGISTER | sys::NFF_DISABLE_AUTO_START,
            )?
        };
        driver.set_rules_ex(&[])?;
        drop(driver);
        Ok(())
    }
}

/// Clears rules and joins SDK callback threads before releasing the handler and DLL.
/// Kept on its owner thread to avoid shutdown from a callback thread.
pub struct Driver {
    api: Arc<Api>,
    _handler: Box<NF_EventHandler>,
    _lease: Lease,
    _owner_thread: PhantomData<Rc<()>>,
}
impl Driver {
    pub fn set_rules_ex(&self, rules: &[sys::NF_RULE_EX]) -> Result<(), Error> {
        let count = i32::try_from(rules.len()).map_err(|_| Error::TooManyRules)?;
        let pointer = if rules.is_empty() {
            std::ptr::null()
        } else {
            rules.as_ptr()
        };
        check(
            unsafe { (self.api.raw.set_rules_ex)(pointer, count) },
            "set NetFilter extended rules",
        )
    }

    pub fn set_rules(&self, rules: &[NF_RULE]) -> Result<(), Error> {
        let count = i32::try_from(rules.len()).map_err(|_| Error::TooManyRules)?;
        let pointer = if rules.is_empty() {
            std::ptr::null()
        } else {
            rules.as_ptr()
        };
        check(
            unsafe { (self.api.raw.set_rules)(pointer, count) },
            "set NetFilter interception rules",
        )
    }
}
impl Drop for Driver {
    fn drop(&mut self) {
        unsafe {
            (self.api.raw.set_rules)(std::ptr::null(), 0);
            (self.api.raw.free)();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lease_excludes_concurrent_attachments_and_releases_on_error() {
        let failed_attach = || -> Result<(), Error> {
            let _lease = Lease::acquire()?;
            assert!(matches!(Lease::acquire(), Err(Error::AlreadyAttached)));
            check(-1, "connect to NetFilter driver")
        };
        assert!(matches!(
            failed_attach(),
            Err(Error::Status { code: -1, .. })
        ));
        let lease = Lease::acquire().unwrap();
        drop(lease);
        assert!(Lease::acquire().is_ok());
    }

    #[test]
    fn relative_dll_path_is_rejected_before_loading() {
        assert!(matches!(
            Api::load(Path::new("nfapi.dll")),
            Err(Error::InvalidPath)
        ));
    }
}
