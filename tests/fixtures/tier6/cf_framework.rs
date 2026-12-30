use std::ffi::{c_char, c_void, CString};

type CFAllocatorRef = *const c_void;
type CFStringRef = *const c_void;
type CFTypeRef = *const c_void;
type CFStringEncoding = u32;
type CFIndex = isize;

const K_CF_STRING_ENCODING_UTF8: CFStringEncoding = 0x0800_0100;

extern "C" {
    fn CFStringCreateWithCString(
        alloc: CFAllocatorRef,
        c_str: *const c_char,
        encoding: CFStringEncoding,
    ) -> CFStringRef;
    fn CFStringGetLength(the_string: CFStringRef) -> CFIndex;
    fn CFRelease(cf: CFTypeRef);
}

fn main() {
    let text = CString::new("mac-mold-CoreFoundation-ok").unwrap();
    unsafe {
        let cf_str = CFStringCreateWithCString(
            std::ptr::null(),
            text.as_ptr(),
            K_CF_STRING_ENCODING_UTF8,
        );
        assert!(!cf_str.is_null(), "CFStringCreateWithCString returned null");
        let len = CFStringGetLength(cf_str);
        CFRelease(cf_str);
        println!("CoreFoundation: len={}", len);
    }
}
