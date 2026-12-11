use crate::error::{AppError, AppResult};
use tokio::sync::mpsc;

#[derive(Debug, Clone, Copy)]
pub struct NetworkInterfaceEvent {
    pub interface_index: u32,
}

#[cfg(windows)]
pub struct NetworkWatcher {
    handle: windows::Win32::Foundation::HANDLE,
    _sender_ptr: *mut mpsc::UnboundedSender<NetworkInterfaceEvent>,
}

#[cfg(windows)]
unsafe impl Send for NetworkWatcher {}

#[cfg(windows)]
impl NetworkWatcher {
    pub fn start() -> AppResult<(Self, mpsc::UnboundedReceiver<NetworkInterfaceEvent>)> {
        use std::ffi::c_void;
        use windows::Win32::Foundation::{HANDLE, NO_ERROR};
        use windows::Win32::NetworkManagement::IpHelper::{
            NotifyIpInterfaceChange, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
        };
        use windows::Win32::Networking::WinSock::AF_INET;

        unsafe extern "system" fn callback(
            caller_context: *const c_void,
            row: *const MIB_IPINTERFACE_ROW,
            _notification_type: MIB_NOTIFICATION_TYPE,
        ) {
            if caller_context.is_null() {
                return;
            }
            let tx = &*(caller_context as *const mpsc::UnboundedSender<NetworkInterfaceEvent>);
            let idx = if row.is_null() {
                0
            } else {
                (*row).InterfaceIndex
            };
            let _ = tx.send(NetworkInterfaceEvent {
                interface_index: idx,
            });
        }

        let (tx, rx) = mpsc::unbounded_channel();
        let boxed = Box::new(tx);
        let sender_ptr = Box::into_raw(boxed);
        let mut handle = HANDLE::default();

        let status = unsafe {
            NotifyIpInterfaceChange(
                AF_INET,
                Some(callback),
                Some(sender_ptr as *const c_void),
                false,
                &mut handle,
            )
        };

        if status != NO_ERROR {
            unsafe {
                drop(Box::from_raw(sender_ptr));
            }
            return Err(AppError::Internal(format!(
                "Win32 NotifyIpInterfaceChange gagal didaftarkan (kode: {}).",
                status.0
            )));
        }

        Ok((
            Self {
                handle,
                _sender_ptr: sender_ptr,
            },
            rx,
        ))
    }
}

#[cfg(windows)]
impl Drop for NetworkWatcher {
    fn drop(&mut self) {
        use windows::Win32::NetworkManagement::IpHelper::CancelMibChangeNotify2;
        unsafe {
            let _ = CancelMibChangeNotify2(self.handle);
            if !self._sender_ptr.is_null() {
                drop(Box::from_raw(self._sender_ptr));
            }
        }
    }
}

#[cfg(not(windows))]
pub struct NetworkWatcher;

#[cfg(not(windows))]
impl NetworkWatcher {
    pub fn start() -> AppResult<(Self, mpsc::UnboundedReceiver<NetworkInterfaceEvent>)> {
        let (_tx, rx) = mpsc::unbounded_channel();
        Ok((Self, rx))
    }
}
