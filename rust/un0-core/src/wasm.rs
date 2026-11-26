//! Safe, narrow WebAssembly bridge. Intentionally no imported DOM, fetch, or OS APIs.
//! Uses byte-by-byte exchange to avoid unchecked raw pointers and unsafe blocks.
//! This interface is a prototype, not a proven sandbox or stable ABI.
use super::{readonly::ReadonlyPlan, web::BrowserSession, MAX_SOURCE_BYTES};
use std::{cell::RefCell, str};

const MAX_INPUT_BYTES: usize = 4 * 256;
const MAX_VIEW_BYTES: usize = 256 * 1024;
const MAX_ERROR_BYTES: usize = 2048;

#[derive(Default)]
struct Bridge {
    source: Vec<u8>,
    input: Vec<u8>,
    vm: Option<BrowserSession>,
    readonly: ReadonlyPlan,
    view: Vec<u8>,
    error: Vec<u8>,
}
thread_local! {
    static BRIDGE: RefCell<Bridge> = RefCell::new(Bridge::default());
}
fn success(b: &mut Bridge, json: String) -> i32 {
    if json.len() > MAX_VIEW_BYTES {
        return fail(b, "View exceeds size limit");
    }
    b.view = json.into_bytes();
    b.error.clear();
    0
}
fn fail(b: &mut Bridge, message: &str) -> i32 {
    b.error = message.as_bytes().iter().copied().take(MAX_ERROR_BYTES).collect();
    -1
}

#[unsafe(no_mangle)]
pub extern "C" fn un0_reset() {
    BRIDGE.with(|s| *s.borrow_mut() = Bridge::default());
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_source_push(byte: u32) -> i32 {
    BRIDGE.with(|s| {
        let mut b = s.borrow_mut();
        if byte > 255 || b.source.len() >= MAX_SOURCE_BYTES {
            return fail(&mut b, "UNØ source byte limit exceeded");
        }
        b.source.push(byte as u8);
        0
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_source_commit() -> i32 {
    BRIDGE.with(|s| {
        let mut b = s.borrow_mut();
        b.view.clear();
        b.vm = None;
        let result = str::from_utf8(&b.source)
            .map_err(|_| "Invalid UTF-8 source".to_string())
            .and_then(BrowserSession::new);
        b.source.clear();
        match result {
            Ok(vm) => match vm.view_json() {
                Ok(json) => {
                    b.vm = Some(vm);
                    success(&mut b, json)
                }
                Err(e) => fail(&mut b, &e),
            },
            Err(e) => fail(&mut b, &e),
        }
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_click(index: u32) -> i32 {
    BRIDGE.with(|s| {
        let mut b = s.borrow_mut();
        let result = match b.vm.as_mut() {
            Some(vm) => vm.click(index as usize).and_then(|_| vm.view_json()),
            None => Err("No program loaded".to_string()),
        };
        match result {
            Ok(json) => success(&mut b, json),
            Err(e) => fail(&mut b, &e),
        }
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_input_reset() {
    BRIDGE.with(|s| s.borrow_mut().input.clear());
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_input_push(byte: u32) -> i32 {
    BRIDGE.with(|s| {
        let mut b = s.borrow_mut();
        if byte > 255 || b.input.len() >= MAX_INPUT_BYTES {
            return fail(&mut b, "Input byte limit exceeded");
        }
        b.input.push(byte as u8);
        0
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_input_commit(index: u32) -> i32 {
    BRIDGE.with(|s| {
        let mut b = s.borrow_mut();
        let decoded = str::from_utf8(&b.input)
            .map(|input| input.to_owned())
            .map_err(|_| "Invalid UTF-8 input".to_string());
        b.input.clear();
        let result = decoded.and_then(|input| {
            match b.vm.as_mut() {
                Some(vm) => vm.change_input(index as usize, &input).and_then(|_| vm.view_json()),
                None => Err("No program loaded".to_string()),
            }
        });
        match result {
            Ok(json) => success(&mut b, json),
            Err(e) => fail(&mut b, &e),
        }
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_record_action(row_id: u32, action: u32) -> i32 {
    BRIDGE.with(|s| {
        let mut b = s.borrow_mut();
        let result = match b.vm.as_mut() {
            Some(vm) => vm.record_action(row_id as usize, action).and_then(|_| vm.view_json()),
            None => Err("No program loaded".to_string()),
        };
        match result {
            Ok(json) => success(&mut b,json),
            Err(e) => fail(&mut b,&e),
        }
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_record_edit(row_id: u32, field: u32) -> i32 {
    BRIDGE.with(|s| {
        let mut b = s.borrow_mut();
        let decoded = str::from_utf8(&b.input).map(|s| s.to_owned())
            .map_err(|_| "Invalid UTF-8 input".to_string());
        b.input.clear();
        let result = decoded.and_then(|value| {
            match b.vm.as_mut() {
                Some(vm) => vm.record_edit(row_id as usize,field,&value).and_then(|_| vm.view_json()),
                None => Err("No program loaded".to_string()),
            }
        });
        match result {
            Ok(json) => success(&mut b,json),
            Err(e) => fail(&mut b,&e),
        }
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_generic_draft_edit(collection:u32,field:u32)->i32 {
    BRIDGE.with(|s| {
        let mut b=s.borrow_mut();
        let raw=str::from_utf8(&b.input).map(|s|s.to_owned()).map_err(|_|"Invalid UTF-8 input".to_string());
        b.input.clear();
        let result=raw.and_then(|value|match b.vm.as_mut() {
            Some(vm)=>vm.generic_draft_edit(collection as usize,field as usize,&value).and_then(|_|vm.view_json()),
            None=>Err("No program loaded".into()),
        });
        match result {Ok(json)=>success(&mut b,json),Err(e)=>fail(&mut b,&e)}
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_generic_create(collection:u32)->i32 {
    BRIDGE.with(|s| {
        let mut b=s.borrow_mut();
        let result=match b.vm.as_mut() {
            Some(vm)=>vm.generic_create(collection as usize).and_then(|_|vm.view_json()),
            None=>Err("No program loaded".into()),
        };
        match result {Ok(json)=>success(&mut b,json),Err(e)=>fail(&mut b,&e)}
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_generic_row_edit(collection:u32,id:u32,field:u32)->i32 {
    BRIDGE.with(|s| {
        let mut b=s.borrow_mut();
        let raw=str::from_utf8(&b.input).map(|s|s.to_owned()).map_err(|_|"Invalid UTF-8 input".to_string());
        b.input.clear();
        let result=raw.and_then(|value|match b.vm.as_mut() {
            Some(vm)=>vm.generic_record_edit(collection as usize,id,field as usize,&value).and_then(|_|vm.view_json()),
            None=>Err("No program loaded".into()),
        });
        match result {Ok(json)=>success(&mut b,json),Err(e)=>fail(&mut b,&e)}
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_generic_row_delete(collection:u32,id:u32)->i32 {
    BRIDGE.with(|s| {
        let mut b=s.borrow_mut();
        let result=match b.vm.as_mut() {
            Some(vm)=>vm.generic_record_delete(collection as usize,id).and_then(|_|vm.view_json()),
            None=>Err("No program loaded".into()),
        };
        match result {Ok(json)=>success(&mut b,json),Err(e)=>fail(&mut b,&e)}
    })
}
// Narrow, read-only bridge. These operations never modify the UNØ program VM,
// filesystem or any persistent DØS storage. Input bytes must be supplied through
// un0_input_reset/push; the bridge independently validates all schema and row data.
fn readonly_status(b:&mut Bridge,result:Result<(),String>)->i32 {
    b.view.clear();
    match result {
        Ok(())=>{b.error.clear();0}
        Err(e)=>{
            b.readonly=ReadonlyPlan::new();
            fail(b,&e)
        }
    }
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_readonly_clear() {
    BRIDGE.with(|s|{
        let mut b=s.borrow_mut();
        b.readonly=ReadonlyPlan::new();
        b.vm=None;
        b.source.clear();
        b.input.clear();
        b.view.clear();
        b.error.clear();
    });
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_readonly_field() -> i32 {
    BRIDGE.with(|s|{
        let mut b=s.borrow_mut();
        let value=str::from_utf8(&b.input).map(str::to_string)
            .map_err(|_|"Invalid UTF-8 field specification".to_string());
        b.input.clear();
        let result=value.and_then(|v|b.readonly.field(&v));
        readonly_status(&mut b,result)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_readonly_row_start(id:u32)->i32 {
    BRIDGE.with(|s|{
        let mut b=s.borrow_mut();
        let result=b.readonly.start_row(id);
        readonly_status(&mut b,result)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_readonly_cell()->i32 {
    BRIDGE.with(|s|{
        let mut b=s.borrow_mut();
        let value=str::from_utf8(&b.input).map(str::to_string)
            .map_err(|_|"Invalid UTF-8 record value".to_string());
        b.input.clear();
        let result=value.and_then(|v|b.readonly.value(&v));
        readonly_status(&mut b,result)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_readonly_row_commit()->i32 {
    BRIDGE.with(|s|{
        let mut b=s.borrow_mut();
        let result=b.readonly.finish_row();
        readonly_status(&mut b,result)
    })
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_readonly_finalize()->i32 {
    BRIDGE.with(|s|{
        let mut b=s.borrow_mut();
        match b.readonly.view_json() {
            Ok(plan)=>success(&mut b,plan),
            Err(e)=>{
                b.readonly=ReadonlyPlan::new();
                b.view.clear();
                fail(&mut b,&e)
            }
        }
    })
}

/// The trusted host has already authorized the exact namespace and delivered
/// a bounded typed snapshot. The source may only reference that one grant.
/// This compiles an UNØ program but never enables arbitrary network/file access.
/// No editable BrowserSession is exposed through the public program binding.
#[unsafe(no_mangle)]
pub extern "C" fn un0_readonly_program_bind() -> i32 {
    BRIDGE.with(|s| {
        let mut b=s.borrow_mut();
        let program=str::from_utf8(&b.source).map(str::to_string)
            .map_err(|_|"Invalid UTF-8 UNØ source".to_string());
        let alias=str::from_utf8(&b.input).map(str::to_string)
            .map_err(|_|"Invalid UTF-8 read grant".to_string());
        b.source.clear();
        b.input.clear();
        b.view.clear();
        b.vm=None;
        let result=program.and_then(|program|{
            let alias=alias?;
            let snapshot=b.readonly.authorized_snapshot()?;
            let session=BrowserSession::new_with_grant(&program,Some((&alias,snapshot)))?;
            let plan=session.view_json()?;
            // The Rust UI nodes for readonly data have no mutation actions.
            // In this binding only a single readonly-recordset node is accepted.
            if session.nodes().len()!=1 ||
               !matches!(session.nodes()[0], super::web::UiNode::ReadonlyRows{..}) {
                return Err("Readonly program may render exactly one rows statement".into());
            }
            Ok(plan.replacen("{\"version\":1,", "{\"version\":1,\"readonly\":true,",1))
        });
        b.readonly=ReadonlyPlan::new();
        match result {
            Ok(json)=>success(&mut b,json),
            Err(e)=>fail(&mut b,&e)
        }
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn un0_view_len() -> u32 {
    BRIDGE.with(|s| s.borrow().view.len() as u32)
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_view_byte(index: u32) -> u32 {
    BRIDGE.with(|s| s.borrow().view.get(index as usize).copied().map_or(256, u32::from))
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_error_len() -> u32 {
    BRIDGE.with(|s| s.borrow().error.len() as u32)
}
#[unsafe(no_mangle)]
pub extern "C" fn un0_error_byte(index: u32) -> u32 {
    BRIDGE.with(|s| s.borrow().error.get(index as usize).copied().map_or(256, u32::from))
}
