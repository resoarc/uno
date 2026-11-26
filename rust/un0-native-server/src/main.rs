#[cfg(all(feature = "preview-v09", feature = "d0s-v4-lab"))]
compile_error!("preview-v09 and d0s-v4-lab are mutually exclusive");

mod app;
mod dos;
#[cfg(any(test,feature = "d0s-v4-lab"))]
mod page_store;
mod http;
mod identity;
mod instance_backup;
#[cfg(feature="d0s-v4-lab")]
mod catalog_backup;
mod project;
mod registry;
mod witness;

use crate::registry::Root;
use std::{env, fs, path::PathBuf};

#[cfg(feature = "preview-v09")]
fn preview_command_allowed(cmd: &str) -> bool {
    matches!(
        cmd,
        "capabilities" | "init" | "tenant-add" | "tenant-disable" |
        "user-add" | "user-role" | "user-disable" | "verify" | "serve" |
        "witness-keygen" | "witness-serve" | "witness-enroll" | "witness-status"
    )
}

#[cfg(all(test, feature = "preview-v09"))]
mod preview_scope_tests {
    use super::preview_command_allowed;

    #[test]
    fn preview_scope_accepts_only_local_demo_commands() {
        for cmd in [
            "capabilities", "init", "tenant-add", "tenant-disable", "user-add",
            "user-role", "user-disable", "verify", "serve", "witness-keygen",
            "witness-serve", "witness-enroll", "witness-status",
        ] {
            assert!(preview_command_allowed(cmd));
        }
        for cmd in [
            "", "unknown", "project-check", "project-run", "project-serve",
            "instance-backup", "instance-restore", "dos-backup", "dos-restore-missing",
            "witness-disaster-backup", "witness-disaster-restore", "witness-inspect-db",
            "witness-thaw", "witness-export", "witness-import", "witness-retain",
            "witness-freeze", "witness-rotate", "witness-compact", "witness-checkpoint",
            "witness-recover", "d0s-v4-lab-init", "d0s-v4-lab-serve",
            "d0s-v4-lab-migrate", "d0s-v4-lab-export-recovery",
            "d0s-v4-lab-restore-layout", "instance-metadata-restore",
        ] {
            assert!(!preview_command_allowed(cmd), "unexpected command: {cmd}");
        }
    }
}

fn main() {
    if let Err(e) = run() {
        eprintln!("UNØ native server: {e}");
        std::process::exit(1);
    }
}
fn run() -> Result<(), String> {
    let args = env::args().collect::<Vec<_>>();
    if args.len() < 3 {
        return Err("Usage: init ROOT | tenant-add ROOT TENANT | tenant-disable ROOT TENANT | user-add ROOT TENANT USER ROLE | user-role ROOT TENANT USER ROLE | user-disable ROOT TENANT USER | serve ROOT TENANT APP.un0 PORT".into());
    }
    let cmd = args[1].as_str();
    #[cfg(feature = "preview-v09")]
    if !preview_command_allowed(cmd) {
        return Err("command unavailable in v0.9 local Developer Preview".into());
    }
    #[cfg(feature = "preview-v09")]
    if cmd == "capabilities" && args.len() == 3 && args[2] == "preview" {
        println!("preview_v09=true;scope=local-legacy-demo");
        return Ok(());
    }
    if cmd=="capabilities" && args.len()==3 && args[2]=="native"{
        println!("catalog_v4={}",cfg!(feature="d0s-v4-lab"));
        return Ok(());
    }

    #[cfg(feature="d0s-v4-lab")]
    if cmd=="d0s-v4-lab-check"{
        if args.len()!=3{return Err("d0s-v4-lab-check requires ABS_CONFIG".into());}
        return page_store::runtime_check(&PathBuf::from(&args[2]));
    }

    if matches!(cmd, "project-check" | "project-run" | "project-serve") {
        if args.len() != 4 {
            return Err("managed project command requires ABS_POLICY ABS_PROJECT_JSON".into());
        }
        return project::command(cmd, &PathBuf::from(&args[2]), &PathBuf::from(&args[3]));
    }
    match cmd {
        #[cfg(feature="d0s-v4-lab")]
        "instance-metadata-backup" if args.len()==5&&args[4]=="--offline-approved"=>{
            let n=instance_backup::backup_metadata(&PathBuf::from(&args[2]),&PathBuf::from(&args[3]))?;
            println!("INSTANCE_METADATA_BACKUP_OK databases={n}; separate catalog archives required");
            return Ok(());
        }
        #[cfg(feature="d0s-v4-lab")]
        "instance-metadata-restore" if args.len()==6&&args[5]=="--offline-approved"=>{
            let n=instance_backup::restore_metadata(&PathBuf::from(&args[2]),&PathBuf::from(&args[3]),&PathBuf::from(&args[4]))?;
            println!("INSTANCE_METADATA_RESTORE_OK databases={n}; catalog recovery required");
            return Ok(());
        }
        "instance-backup" if args.len() == 5 && args[4] == "--offline-approved" => {
            let n = instance_backup::backup(&PathBuf::from(&args[2]), &PathBuf::from(&args[3]))?;
            println!("INSTANCE_BACKUP_OK databases={n}");
            return Ok(());
        }
        "instance-restore" if args.len() == 6 && args[5] == "--offline-approved" => {
            let n = instance_backup::restore(
                &PathBuf::from(&args[2]),
                &PathBuf::from(&args[3]),
                &PathBuf::from(&args[4]),
            )?;
            println!("INSTANCE_RESTORE_OK databases={n}");
            return Ok(());
        }
        "dos-backup" | "dos-restore-missing"
            if args.len() == 6 && args[5] == "--offline-approved" =>
        {
            let key = registry::read_key(&PathBuf::from(&args[3]))?;
            let db = dos::Database::from_secret(PathBuf::from(&args[2]), &key)?;
            let path = PathBuf::from(&args[4]);
            let state = if cmd == "dos-backup" {
                db.backup(&path)?
            } else {
                db.restore_missing(&path)?
            };
            println!(
                "{}",
                serde_json::to_string(&state).map_err(|_| "state encoding")?
            );
            return Ok(());
        }
        "witness-disaster-backup" if args.len() == 5 && args[4] == "--offline-approved" => {
            let digest =
                witness::disaster_backup(&PathBuf::from(&args[2]), &PathBuf::from(&args[3]))?;
            println!("WITNESS_DR_MANIFEST_SHA256={digest}");
            return Ok(());
        }
        "witness-disaster-restore" if args.len() == 7 && args[6] == "--offline-approved" => {
            witness::disaster_restore(
                &PathBuf::from(&args[2]),
                &PathBuf::from(&args[3]),
                &args[4],
                &args[5],
            )?;
            println!("WITNESS_DR_RESTORE_OK");
            return Ok(());
        }
        "witness-keygen" if args.len() == 3 => {
            println!("{}", witness::keygen(&PathBuf::from(&args[2]))?);
            return Ok(());
        }
        "witness-serve" if args.len() == 3 => return witness::daemon(&PathBuf::from(&args[2])),
        "witness-inspect-db" if args.len() == 5 && args[4] == "--offline-approved" => {
            let db = PathBuf::from(&args[2]);
            let key = registry::read_key(&PathBuf::from(&args[3]))?;
            let db = dos::Database::from_secret(db, &key)?;
            println!(
                "{}",
                serde_json::to_string(&db.inspect_witness_state()?)
                    .map_err(|_| "state encoding")?
            );
            return Ok(());
        }
        "witness-thaw" if args.len() == 8 && args[7] == "--offline-approved" => {
            let observed = witness::State::new(
                args[4].parse::<u64>().map_err(|_| "invalid sequence")?,
                args[5].clone(),
            );
            return witness::thaw(&PathBuf::from(&args[2]), &args[3], observed, &args[6]);
        }
        "witness-export" if args.len() == 10 && args[9] == "--offline-approved" => {
            return witness::export_stream(
                &PathBuf::from(&args[2]),
                &args[3],
                &args[4],
                &args[5],
                &PathBuf::from(&args[6]),
                &PathBuf::from(&args[7]),
                &args[8],
            );
        }
        "witness-import" if args.len() == 10 && args[9] == "--offline-approved" => {
            let state = witness::State::new(
                args[7].parse::<u64>().map_err(|_| "invalid sequence")?,
                args[8].clone(),
            );
            return witness::import_stream(
                &PathBuf::from(&args[2]),
                &args[3],
                &args[4],
                &PathBuf::from(&args[5]),
                &PathBuf::from(&args[6]),
                state,
            );
        }
        "witness-status" if args.len() == 3 => {
            let client = witness::configured(&PathBuf::from(&args[2]))?
                .ok_or("protected policy required")?;
            println!(
                "{}",
                serde_json::to_string(&client.status()?).map_err(|_| "status encoding")?
            );
            return Ok(());
        }
        "witness-retain" if args.len() == 7 && args[6] == "--offline-approved" => {
            let days = args[5]
                .parse::<u64>()
                .map_err(|_| "invalid retention days")?;
            let changed = witness::retain(
                &PathBuf::from(&args[2]),
                &args[3],
                &PathBuf::from(&args[4]),
                days,
            )?;
            println!(
                "WITNESS_RETENTION_{}",
                if changed {
                    "ARCHIVED"
                } else {
                    "NOT_DUE_OR_NO_BENEFIT"
                }
            );
            return Ok(());
        }
        "witness-freeze" if args.len() == 5 => {
            return witness::freeze(&PathBuf::from(&args[2]), &args[3], &args[4]);
        }
        "witness-rotate" if args.len() == 8 && args[7] == "--offline-approved" => {
            return witness::rotate(
                &PathBuf::from(&args[2]),
                &args[3],
                &args[4],
                &PathBuf::from(&args[5]),
                &args[6],
            );
        }
        "witness-compact" if args.len() == 6 && args[5] == "--offline-approved" => {
            return witness::compact(&PathBuf::from(&args[2]), &args[3], &PathBuf::from(&args[4]));
        }
        "witness-checkpoint" if args.len() == 5 => {
            return witness::checkpoint(
                &PathBuf::from(&args[2]),
                &args[3],
                &PathBuf::from(&args[4]),
            );
        }
        "witness-enroll" | "witness-recover"
            if args.len() == 5 && args[4] == "--offline-approved" =>
        {
            let db = PathBuf::from(&args[2]);
            let key = registry::read_key(&PathBuf::from(&args[3]))?;
            let db = dos::Database::from_secret(db, &key)?;
            if cmd == "witness-enroll" {
                db.enroll_witness()?;
            } else {
                db.recover_witness()?;
            }
            println!("WITNESS_OPERATION_OK");
            return Ok(());
        }
        _ => {}
    }
    let base = PathBuf::from(&args[2]);
    if !base.is_absolute() {
        return Err("absolute private ROOT required".into());
    }
    if cmd == "init" {
        if args.len() != 3 {
            return Err("init expects ROOT".into());
        }
        Root::create(&base)?;
        println!("NATIVE_ROOT_INITIALIZED");
        return Ok(());
    }
    let root = Root::open(&base)?;
    // All supported administrator mutations acquire the same OS lock as HTTP commits.
    let _fence = if matches!(
        cmd,
        "tenant-add" | "tenant-disable" | "user-add" | "user-role" | "user-disable"
    ) {
        Some(root.authorization_fence()?)
    } else {
        None
    };
    match cmd {
        "tenant-add" if args.len() == 4 => {
            root.create_tenant(&args[3])?;
            println!("TENANT_CREATED");
        }
        "verify" if args.len() == 4 => {
            let account = root.tenant(&args[3])?;
            let identities = account.identity.store.snapshot()?;
            let records = account.data.snapshot()?;
            println!(
                "NATIVE_DOS_VERIFIED tenant={} identity_keys={} app_keys={}",
                args[3],
                identities.len(),
                records.len()
            );
        }
        "tenant-disable" if args.len() == 4 => {
            root.disable_tenant(&args[3])?;
            println!("TENANT_DISABLED");
        }
        "user-add" if args.len() == 6 => {
            let password = env::var("UN0_NATIVE_OPERATOR_PASSWORD")
                .map_err(|_| "UN0_NATIVE_OPERATOR_PASSWORD environment variable required")?;
            let identity = root.tenant(&args[3])?.identity;
            let totp = identity.enroll(&args[4], &password, &args[5])?;
            println!("USER_ENROLLED: {}", args[4]);
            println!("TOTP_ENROLLMENT_SECRET_BASE32: {totp}");
            println!("Treat the TOTP secret as sensitive; do not put it in shell history.");
        }
        "user-role" if args.len() == 6 => {
            root.tenant(&args[3])?
                .identity
                .change_role(&args[4], &args[5])?;
            println!("ROLE_UPDATED");
        }
        "user-disable" if args.len() == 5 => {
            root.tenant(&args[3])?.identity.disable(&args[4])?;
            println!("USER_DISABLED");
        }

        #[cfg(feature="d0s-v4-lab")]
        "d0s-v4-lab-serve" if args.len()==6 && args[5]=="--isolated-approved"=>{
            let tenant=root.tenant(&args[3])?;
            tenant.data.require_unused_application()?;

            let transfer=tenant.base.join("d0s-v4-lab").join("catalog-transfer.json");
            let transfer_present=match fs::symlink_metadata(&transfer){Ok(_)=>true,Err(e) if e.kind()==std::io::ErrorKind::NotFound=>false,Err(_)=>return Err("cannot verify transfer config".into())};
            let application=if transfer_present{
                let binding=tenant.catalog_binding(true)?;
                tenant.data.require_catalog_backend(&binding)?;
                let(source,backend)=page_store::RuntimeBackend::open_transferred_catalog_bound(&tenant.base,&tenant.tenant,false,&binding)?;
                app::Applications::new_tenant_catalog(source,tenant.data,backend)?
            }else if page_store::TenantRuntime::layout_present(&tenant.base)?{
                let binding=tenant.catalog_binding(false)?;
                tenant.data.require_catalog_backend(&binding)?;
                let(source,backend)=page_store::TenantRuntime::open_lab_bound(&tenant.base,&tenant.tenant,false,&binding)?;
                app::Applications::new_tenant_catalog(source,tenant.data,backend)?
            }else{
                tenant.data.require_unclaimed_backend()?;
                let(source,backends)=page_store::RuntimeBackend::open_lab_all(&tenant.base,&tenant.tenant)?;
                app::Applications::new_v4_multi(source,tenant.data,backends)?
            };
            let port:u16=args[4].parse().map_err(|_|"invalid TCP port")?;
            http::serve(root,args[3].clone(),tenant.identity,application,port)?;
        }
        #[cfg(feature="d0s-v4-lab")]
        "d0s-v4-lab-export-recovery" if args.len()==6&&args[5]=="--offline-approved"=>{
            let tenant=root.tenant(&args[3])?;
            let n=catalog_backup::export_recovery(&tenant.base,&tenant.tenant,&PathBuf::from(&args[4]))?;
            println!("D0S_PRIVATE_RECOVERY_EXPORTED files={n}; protect separately");
        }
        #[cfg(feature="d0s-v4-lab")]
        "d0s-v4-lab-restore-layout" if args.len()==7&&args[6]=="--offline-approved"=>{
            let tenant=root.tenant(&args[3])?;
            let n=catalog_backup::restore_layout(&tenant.base,&tenant.tenant,&PathBuf::from(&args[4]),&PathBuf::from(&args[5]))?;
            println!("D0S_LAYOUT_RESTORE_OK objects={n}");
        }
        #[cfg(feature="d0s-v4-lab")]
        "d0s-v4-lab-backup"|"d0s-v4-lab-restore-pages" if args.len()==6&&args[5]=="--offline-approved"=>{
            let tenant=root.tenant(&args[3])?;
            let path=PathBuf::from(&args[4]);
            let n=if cmd=="d0s-v4-lab-backup"{catalog_backup::backup(&tenant.base,&tenant.tenant,&path)?}else{catalog_backup::restore(&tenant.base,&tenant.tenant,&path)?};
            println!("D0S_PAGE_BACKUP_OPERATION_OK objects={n}");
        }
        #[cfg(feature="d0s-v4-lab")]
        "d0s-v4-lab-init" if args.len()==5 && args[4]=="--isolated-approved"=>{
            let tenant=root.tenant(&args[3])?;
            instance_backup::absent(&tenant.base.join("catalog-recovery-required"))?;
            tenant.data.require_unused_application()?;
            let binding=tenant.catalog_binding(false)?;
            tenant.data.claim_catalog_backend(&binding)?;
            let (source,backend)=page_store::TenantRuntime::open_lab_bound(&tenant.base,&tenant.tenant,true,&binding)?;
            tenant.data.require_catalog_backend(&tenant.catalog_binding(false)?)?;
            app::Applications::new_tenant_catalog(source,tenant.data,backend)?;
            println!("D0S_CATALOG_INITIALIZED");
        }
        #[cfg(feature="d0s-v4-lab")]
        "d0s-v4-lab-migrate" if args.len()==5 && args[4]=="--isolated-approved"=>{
            let tenant=root.tenant(&args[3])?;
            tenant.data.require_unused_application()?;
            let binding=tenant.catalog_binding(true)?;
            tenant.data.claim_catalog_backend(&binding)?;
            let (source,backend)=page_store::RuntimeBackend::open_transferred_catalog_bound(&tenant.base,&tenant.tenant,true,&binding)?;
            tenant.data.require_catalog_backend(&tenant.catalog_binding(true)?)?;
            app::Applications::new_tenant_catalog(source,tenant.data,backend)?;
            println!("D0S_CATALOG_MIGRATION_COMPLETE");
        }
        "serve" if args.len() == 6 => {
            let tenant = root.tenant(&args[3])?;
            tenant.require_legacy_backend()?;
            let source_path = PathBuf::from(&args[4]);
            if !source_path.is_absolute()
                || source_path.extension().and_then(|s| s.to_str()) != Some("un0")
            {
                return Err("absolute .un0 file required".into());
            }
            let meta = fs::symlink_metadata(&source_path).map_err(|e| e.to_string())?;
            if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 196608 {
                return Err("invalid UNØ source metadata".into());
            }
            let source = fs::read_to_string(&source_path).map_err(|e| e.to_string())?;
            let application = app::Applications::new(source, tenant.data)?;
            application.initialize()?;
            let port: u16 = args[5].parse().map_err(|_| "invalid TCP port")?;
            http::serve(root, args[3].clone(), tenant.identity, application, port)?;
        }
        _ => return Err("invalid native server command or arguments".into()),
    }
    Ok(())
}
