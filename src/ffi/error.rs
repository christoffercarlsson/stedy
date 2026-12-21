use {crate::Error, core::ffi::c_int};

impl Error {
    pub(crate) const fn code(self) -> c_int {
        self as c_int
    }

    pub(crate) const fn status(result: Result<(), Self>) -> c_int {
        match result {
            Ok(()) => 0,
            Err(error) => error.code(),
        }
    }
}
