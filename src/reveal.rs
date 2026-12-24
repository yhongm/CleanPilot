//! 在系统文件管理器中定位一个文件。
//!
//! Windows 上不能用 `Command` 去跑 `explorer /select`。那个进程会立刻退出，
//! 真正开窗口的是已经在跑的资源管理器，而它拿不到前台权，窗口就开在应用后面。
//! 用户点了文件，只会觉得什么都没发生。

use std::io;
use std::path::Path;

pub fn open(path: &Path) -> Result<(), String> {
    if !path.exists() {
        return Err("文件已经不在原处，无法定位".to_owned());
    }
    platform::open(path).map_err(|err| format!("无法打开文件管理器：{err}"))
}

#[cfg(windows)]
mod platform {
    use super::*;
    use std::os::windows::ffi::OsStrExt;

    const COINIT_APARTMENTTHREADED: u32 = 2;
    const SW_SHOW: i32 = 5;
    const SW_RESTORE: i32 = 9;
    const ASFW_ANY: u32 = 0xFFFF_FFFF;

    // SAFETY: 本模块只调用资源管理器定位与窗口前置，指针都来自当次调用的 PIDL，
    // 用完即释放，不跨线程保存。
    #[allow(unsafe_code)]
    #[link(name = "shell32")]
    unsafe extern "system" {
        fn ILCreateFromPathW(path: *const u16) -> *mut core::ffi::c_void;
        fn ILClone(pidl: *const core::ffi::c_void) -> *mut core::ffi::c_void;
        fn ILRemoveLastID(pidl: *mut core::ffi::c_void) -> i32;
        fn ILFindLastID(pidl: *const core::ffi::c_void) -> *const core::ffi::c_void;
        fn ILFree(pidl: *mut core::ffi::c_void);
        fn SHOpenFolderAndSelectItems(
            folder: *const core::ffi::c_void,
            count: u32,
            children: *const *const core::ffi::c_void,
            flags: u32,
        ) -> i32;
        fn SHGetFileInfoW(
            path: *const u16,
            attributes: u32,
            info: *mut ShFileInfo,
            info_size: u32,
            flags: u32,
        ) -> usize;
    }

    const SHGFI_DISPLAYNAME: u32 = 0x200;

    #[repr(C)]
    struct ShFileInfo {
        icon: isize,
        icon_index: i32,
        attributes: u32,
        display_name: [u16; 260],
        type_name: [u16; 80],
    }

    #[allow(unsafe_code)]
    #[link(name = "ole32")]
    unsafe extern "system" {
        fn CoInitializeEx(reserved: *mut core::ffi::c_void, model: u32) -> i32;
        fn CoUninitialize();
    }

    #[allow(unsafe_code)]
    #[link(name = "user32")]
    unsafe extern "system" {
        fn AllowSetForegroundWindow(process_id: u32) -> i32;
        fn EnumWindows(
            callback: unsafe extern "system" fn(*mut core::ffi::c_void, isize) -> i32,
            param: isize,
        ) -> i32;
        fn GetClassNameW(hwnd: *mut core::ffi::c_void, buffer: *mut u16, max: i32) -> i32;
        fn GetWindowTextW(hwnd: *mut core::ffi::c_void, buffer: *mut u16, max: i32) -> i32;
        fn IsWindowVisible(hwnd: *mut core::ffi::c_void) -> i32;
        fn IsIconic(hwnd: *mut core::ffi::c_void) -> i32;
        fn ShowWindow(hwnd: *mut core::ffi::c_void, command: i32) -> i32;
        fn SetForegroundWindow(hwnd: *mut core::ffi::c_void) -> i32;
        fn BringWindowToTop(hwnd: *mut core::ffi::c_void) -> i32;
        fn GetForegroundWindow() -> *mut core::ffi::c_void;
        fn GetWindowThreadProcessId(hwnd: *mut core::ffi::c_void, process: *mut u32) -> u32;
        fn AttachThreadInput(from: u32, to: u32, attach: i32) -> i32;
        fn DestroyIcon(icon: isize) -> i32;
    }

    struct Seek {
        folder: String,
        hwnd: *mut core::ffi::c_void,
    }

    #[allow(unsafe_code)]
    unsafe extern "system" fn visit(hwnd: *mut core::ffi::c_void, param: isize) -> i32 {
        let seek = unsafe { &mut *(param as *mut Seek) };
        unsafe {
            if IsWindowVisible(hwnd) == 0 {
                return 1;
            }
            let mut class = [0u16; 64];
            let class_len = GetClassNameW(hwnd, class.as_mut_ptr(), class.len() as i32);
            if class_len <= 0 {
                return 1;
            }
            let class = String::from_utf16_lossy(&class[..class_len as usize]);
            if class != "CabinetWClass" {
                return 1;
            }
            let mut title = [0u16; 512];
            let title_len = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32);
            if title_len <= 0 {
                return 1;
            }
            let title = String::from_utf16_lossy(&title[..title_len as usize]);
            if !title_is_folder(&title, &seek.folder) {
                return 1;
            }
            seek.hwnd = hwnd;
        }
        0
    }

    fn title_is_folder(title: &str, folder: &str) -> bool {
        let title = title.to_lowercase();
        let folder = folder.to_lowercase();
        let Some(rest) = title.strip_prefix(&folder) else {
            return false;
        };
        rest.is_empty() || rest.starts_with(' ') || rest.starts_with('-')
    }

    fn wide(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    pub fn open(path: &Path) -> io::Result<()> {
        // 资源管理器标题用的是显示名：「桌面」而不是 Desktop。对不上就前置不到那扇窗。
        let folder_name = path
            .parent()
            .and_then(display_name)
            .or_else(|| {
                path.parent()
                    .and_then(|parent| parent.file_name())
                    .map(|name| name.to_string_lossy().into_owned())
            })
            .unwrap_or_default();
        let encoded = wide(path);
        // SAFETY: `encoded` 在调用期间存活；PIDL 在函数返回前成对释放。
        #[allow(unsafe_code)]
        let opened = unsafe { select_item(encoded.as_ptr()) };
        if opened.is_err() {
            spawn_explorer(path)?;
        }
        if !folder_name.is_empty() {
            raise_folder(&folder_name);
        }
        Ok(())
    }

    fn display_name(path: &Path) -> Option<String> {
        let encoded = wide(path);
        let mut info = ShFileInfo {
            icon: 0,
            icon_index: 0,
            attributes: 0,
            display_name: [0; 260],
            type_name: [0; 80],
        };
        // SAFETY: `encoded` 与 `info` 只在这次调用里使用。不请求图标，避免额外句柄。
        #[allow(unsafe_code)]
        let found = unsafe {
            SHGetFileInfoW(
                encoded.as_ptr(),
                0,
                &mut info,
                std::mem::size_of::<ShFileInfo>() as u32,
                SHGFI_DISPLAYNAME,
            )
        };
        if info.icon != 0 {
            // SAFETY: 句柄由本次查询返回，用完即毁。
            #[allow(unsafe_code)]
            unsafe {
                DestroyIcon(info.icon);
            }
        }
        if found == 0 {
            return None;
        }
        let len = info
            .display_name
            .iter()
            .position(|unit| *unit == 0)
            .unwrap_or(info.display_name.len());
        let name = String::from_utf16_lossy(&info.display_name[..len]);
        if name.is_empty() { None } else { Some(name) }
    }

    #[allow(unsafe_code)]
    unsafe fn select_item(path: *const u16) -> io::Result<()> {
        unsafe {
            let hr = CoInitializeEx(std::ptr::null_mut(), COINIT_APARTMENTTHREADED);
            let balance = hr == 0 || hr == 1;
            let _ = AllowSetForegroundWindow(ASFW_ANY);
            let file = ILCreateFromPathW(path);
            if file.is_null() {
                if balance {
                    CoUninitialize();
                }
                return Err(io::Error::other("系统无法解析该路径"));
            }
            let folder = ILClone(file);
            if folder.is_null() {
                ILFree(file);
                if balance {
                    CoUninitialize();
                }
                return Err(io::Error::other("系统无法解析所在目录"));
            }
            let removed = ILRemoveLastID(folder);
            let status = if removed != 0 {
                let child = ILFindLastID(file);
                let children = [child];
                SHOpenFolderAndSelectItems(folder, 1, children.as_ptr(), 0)
            } else {
                SHOpenFolderAndSelectItems(file, 0, std::ptr::null(), 0)
            };
            ILFree(folder);
            ILFree(file);
            if balance {
                CoUninitialize();
            }
            if status == 0 {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(status))
            }
        }
    }

    fn spawn_explorer(path: &Path) -> io::Result<()> {
        use std::os::windows::process::CommandExt;
        let text = path.display().to_string();
        if text.contains('"') {
            return Err(io::Error::other("路径含有无法传给文件管理器的字符"));
        }
        std::process::Command::new("explorer")
            .raw_arg(format!("/select,\"{text}\""))
            .spawn()
            .map(|_| ())
    }

    fn raise_folder(folder: &str) {
        let mut seek = Seek {
            folder: folder.to_owned(),
            hwnd: std::ptr::null_mut(),
        };
        // SAFETY: `seek` 只在 EnumWindows 返回前被回调使用。
        #[allow(unsafe_code)]
        unsafe {
            EnumWindows(visit, &mut seek as *mut Seek as isize);
            if !seek.hwnd.is_null() {
                raise(seek.hwnd);
            }
        }
    }

    #[allow(unsafe_code)]
    unsafe fn raise(hwnd: *mut core::ffi::c_void) {
        unsafe {
            let foreground = GetForegroundWindow();
            let foreground_thread = GetWindowThreadProcessId(foreground, std::ptr::null_mut());
            let target_thread = GetWindowThreadProcessId(hwnd, std::ptr::null_mut());
            let attached = foreground_thread != 0
                && target_thread != 0
                && foreground_thread != target_thread
                && AttachThreadInput(foreground_thread, target_thread, 1) != 0;
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else {
                ShowWindow(hwnd, SW_SHOW);
            }
            SetForegroundWindow(hwnd);
            BringWindowToTop(hwnd);
            if attached {
                AttachThreadInput(foreground_thread, target_thread, 0);
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn temp_folder_has_a_display_name() {
            let name = display_name(&std::env::temp_dir()).expect("临时目录应有显示名");
            assert!(!name.is_empty(), "显示名不能是空的");
        }

        #[test]
        fn explorer_title_matches_the_folder_display_name() {
            assert!(title_is_folder("TEMP - 文件资源管理器", "Temp"));
            assert!(title_is_folder("桌面", "桌面"));
            assert!(!title_is_folder("Template - 文件资源管理器", "Temp"));
        }
    }
}

#[cfg(target_os = "macos")]
mod platform {
    use super::*;

    pub fn open(path: &Path) -> io::Result<()> {
        std::process::Command::new("open")
            .arg("-R")
            .arg(path)
            .spawn()
            .map(|_| ())
    }
}

#[cfg(not(any(windows, target_os = "macos")))]
mod platform {
    use super::*;

    pub fn open(path: &Path) -> io::Result<()> {
        let directory = path.parent().unwrap_or(path);
        std::process::Command::new("xdg-open")
            .arg(directory)
            .spawn()
            .map(|_| ())
    }
}
