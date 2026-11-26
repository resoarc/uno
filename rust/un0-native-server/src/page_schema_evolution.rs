//! Offline schema evolution planning, no database writes.
use super::*;

struct Evolution {
    old: Schema,
    new: Schema,
    // One explicit mapping for every destination field.
    columns: Vec<Column>,
}
enum Column {
    Existing(String),
    Default(Scalar),
}
impl Evolution {
    fn new(old: Schema, new: Schema, columns: Vec<Column>) -> Result<Self> {
        check_schema(&old)?;
        check_schema(&new)?;
        if columns.len() != new.fields.len() {
            return Err("schema mapping length".into());
        }
        let mut used = BTreeSet::new();
        for (field, column) in new.fields.iter().zip(&columns) {
            match column {
                Column::Existing(name) => {
                    let source = old
                        .fields
                        .iter()
                        .find(|f| &f.name == name)
                        .ok_or("unknown source field")?;
                    if source.kind != field.kind || !used.insert(name) {
                        return Err("incompatible or duplicate source field".into());
                    }
                }
                Column::Default(v) => check_scalar(field, v)?,
            }
        }
        if used.len() != old.fields.len() {
            return Err("dropping a source field is not supported".into());
        }
        Ok(Self { old, new, columns })
    }

    fn transform(&self, row: &Row) -> Result<Row> {
        check_row(&self.old, row)?;
        let values = self
            .columns
            .iter()
            .map(|c| match c {
                Column::Default(v) => v.clone(),
                Column::Existing(name) => {
                    let i = self
                        .old
                        .fields
                        .iter()
                        .position(|f| &f.name == name)
                        .unwrap();
                    row.values[i].clone()
                }
            })
            .collect();
        let result = Row {
            id: row.id,
            revision: row.revision,
            values,
        };
        check_row(&self.new, &result)?;
        Ok(result)
    }
}
#[test]
fn schema_evolution_add_rename_reorder_preserves_identity() {
    let old = Schema {
        composite: vec![],
        fields: vec![
            Field {
                name: "name".into(),
                kind: Kind::Text,
                indexed: false,
            },
            Field {
                name: "quantity".into(),
                kind: Kind::Int,
                indexed: true,
            },
        ],
    };
    let new = Schema {
        composite: vec![],
        fields: vec![
            Field {
                name: "stock".into(),
                kind: Kind::Int,
                indexed: true,
            },
            Field {
                name: "name".into(),
                kind: Kind::Text,
                indexed: false,
            },
            Field {
                name: "enabled".into(),
                kind: Kind::Bool,
                indexed: true,
            },
        ],
    };
    let plan = Evolution::new(
        old.clone(),
        new.clone(),
        vec![
            Column::Existing("quantity".into()),
            Column::Existing("name".into()),
            Column::Default(Scalar::Bool(true)),
        ],
    )
    .unwrap();
    let r = Row {
        id: 12,
        revision: 7,
        values: vec![Scalar::Text("Cable".into()), Scalar::Int(5)],
    };
    let n = plan.transform(&r).unwrap();
    assert_eq!((n.id, n.revision), (12, 7));
    assert_eq!(
        n.values,
        vec![
            Scalar::Int(5),
            Scalar::Text("Cable".into()),
            Scalar::Bool(true)
        ]
    );
    assert_eq!(entries(&new, &n).len(), 2);
    assert!(
        Evolution::new(
            old.clone(),
            new.clone(),
            vec![
                Column::Existing("quantity".into()),
                Column::Default(Scalar::Text("lost".into())),
                Column::Default(Scalar::Bool(true)),
            ]
        )
        .is_err()
    );
    assert!(
        Evolution::new(
            old.clone(),
            new.clone(),
            vec![
                Column::Existing("name".into()),
                Column::Existing("quantity".into()),
                Column::Default(Scalar::Bool(true)),
            ]
        )
        .is_err()
    );
    assert!(
        Evolution::new(
            old,
            new,
            vec![
                Column::Existing("quantity".into()),
                Column::Existing("name".into()),
                Column::Default(Scalar::Int(1)),
            ]
        )
        .is_err()
    );
    println!("D0S_SCHEMA_EVOLUTION_PLAN_PASS");
}

impl Evolution {
    // Offline candidate creation. This accepts only a standalone indexed table.
    // Adapter allocator metadata and historical evidence require a separate plan.
    fn stage_candidate(
        &self,
        source: &BTreeStore,
        before: &Pin,
        target: &BTreeStore,
    ) -> Result<Pin> {
        if source.objects.store == target.objects.store {
            return Err("schema evolution requires distinct store identities".into());
        }
        let old = Indexed { store: source };
        if old.schema(before)? != self.old {
            return Err("evolution source schema mismatch".into());
        }
        old.audit_bulk(before, None)?;
        let mut rows = Rows::new();
        let mut budget = 0usize;
        bounded_entry(
            &mut rows,
            &mut budget,
            SCHEMA_KEY.into(),
            encode(&self.new)?,
        )?;
        source.scan_each(before, |key, raw| {
            if key.starts_with("row/") {
                let r: Row = decode(raw)?;
                if key != row_key(r.id) {
                    return Err("evolution source row identity".into());
                }
                let transformed = self.transform(&r)?;
                bounded_entry(&mut rows, &mut budget, key.into(), encode(&transformed)?)?;
                for (k, v) in entries(&self.new, &transformed) {
                    bounded_entry(&mut rows, &mut budget, k, v)?;
                }
            }
            Ok(())
        })?;
        let candidate = target.bulk_initial(&target.genesis()?, rows)?;
        self.verify_candidate(source, before, target, &candidate)?;
        Ok(candidate)
    }
    fn verify_candidate(
        &self,
        source: &BTreeStore,
        before: &Pin,
        target: &BTreeStore,
        candidate: &Pin,
    ) -> Result<()> {
        if source.objects.store == target.objects.store {
            return Err("evolution store identity collision".into());
        }
        let old = Indexed { store: source };
        let new = Indexed { store: target };
        if old.schema(before)? != self.old || new.schema(candidate)? != self.new {
            return Err("evolution schema mismatch".into());
        }
        let (count, _) = old.audit_bulk(before, None)?;
        let indexes = index_count(&self.new);
        if new.audit_bulk(candidate, None)? != (count, count * indexes) {
            return Err("evolution candidate count".into());
        }
        source.scan_each(before, |key, raw| {
            if key.starts_with("row/") {
                let row: Row = decode(raw)?;
                let expected = self.transform(&row)?;
                if key != row_key(row.id)
                    || new.row(candidate, &self.new, row.id)?.as_ref() != Some(&expected)
                {
                    return Err("evolution candidate row mismatch".into());
                }
            }
            Ok(())
        })?;
        Ok(())
    }
}
#[test]
fn schema_evolution_separate_candidate_preserves_rows_and_indexes() {
    let root = std::env::temp_dir().join(format!("un0-evolution-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let sp = root.join("source");
    let tp = root.join("candidate");
    fs::create_dir(&sp).unwrap();
    fs::create_dir(&tp).unwrap();
    let source = BTreeStore::open(&sp, [139; 16], &[140; 32]).unwrap();
    let target = BTreeStore::open(&tp, [141; 16], &[142; 32]).unwrap();
    let old = Schema {
        composite: vec![],
        fields: vec![
            Field {
                name: "name".into(),
                kind: Kind::Text,
                indexed: false,
            },
            Field {
                name: "quantity".into(),
                kind: Kind::Int,
                indexed: true,
            },
        ],
    };
    let new = Schema {
        composite: vec![],
        fields: vec![
            Field {
                name: "stock".into(),
                kind: Kind::Int,
                indexed: true,
            },
            Field {
                name: "name".into(),
                kind: Kind::Text,
                indexed: false,
            },
            Field {
                name: "enabled".into(),
                kind: Kind::Bool,
                indexed: true,
            },
        ],
    };
    let plan = Evolution::new(
        old.clone(),
        new.clone(),
        vec![
            Column::Existing("quantity".into()),
            Column::Existing("name".into()),
            Column::Default(Scalar::Bool(true)),
        ],
    )
    .unwrap();
    let t = Indexed { store: &source };
    let p0 = source.genesis().unwrap();
    let p = source.stage(&p0, t.init_plan(&p0, &old).unwrap()).unwrap();
    let p = t
        .stage(
            &p,
            vec![
                Change::Create(2, vec![Scalar::Text("Cable".into()), Scalar::Int(5)]),
                Change::Create(9, vec![Scalar::Text("USB".into()), Scalar::Int(1)]),
            ],
        )
        .unwrap();
    let p = t
        .stage(
            &p,
            vec![Change::Update(
                2,
                1,
                vec![Scalar::Text("Cable".into()), Scalar::Int(8)],
            )],
        )
        .unwrap();
    assert!(plan.stage_candidate(&source, &p, &source).is_err());
    let after = plan.stage_candidate(&source, &p, &target).unwrap();
    let n = Indexed { store: &target };
    let row = n.row(&after, &new, 2).unwrap().unwrap();
    assert_eq!(row.revision, 2);
    assert_eq!(
        row.values,
        vec![
            Scalar::Int(8),
            Scalar::Text("Cable".into()),
            Scalar::Bool(true)
        ]
    );
    assert_eq!(
        n.query(
            &after,
            "enabled",
            Some(&Scalar::Bool(true)),
            None,
            true,
            10,
            None
        )
        .unwrap()
        .0
        .len(),
        2
    );
    assert_eq!(t.audit(&p).unwrap(), (2, 2));
    assert_eq!(n.audit(&after).unwrap(), (2, 4));
    let changed = n
        .stage(
            &after,
            vec![Change::Update(
                2,
                2,
                vec![
                    Scalar::Int(9),
                    Scalar::Text("Cable".into()),
                    Scalar::Bool(true),
                ],
            )],
        )
        .unwrap();
    assert!(
        plan.verify_candidate(&source, &p, &target, &changed)
            .is_err()
    );
    drop(target);
    let target = BTreeStore::open(&tp, [141; 16], &[142; 32]).unwrap();
    plan.verify_candidate(&source, &p, &target, &after).unwrap();
    println!("D0S_SCHEMA_EVOLUTION_CANDIDATE_REOPEN_PASS");
}

use super::un0_adapter::Adapter;
impl Evolution {
    fn adapter_candidate(
        &self,
        source: &BTreeStore,
        before: &Pin,
        old_adapter: &Adapter,
        target: &BTreeStore,
        new_adapter: &Adapter,
    ) -> Result<Pin> {
        if source.objects.store == target.objects.store {
            return Err("evolution requires distinct stores".into());
        }
        let old = Indexed { store: source };
        let (table, next) = old_adapter.evolution_binding(&old, before)?;
        if old_adapter.evolution_schema() != self.old || new_adapter.evolution_schema() != self.new
        {
            return Err("evolution adapter schema mismatch".into());
        }
        old_adapter.migration_audit(&old, before, next)?;
        let mut rows = Rows::new();
        let mut budget = 0usize;
        bounded_entry(
            &mut rows,
            &mut budget,
            SCHEMA_KEY.into(),
            encode(&self.new)?,
        )?;
        let Mutation::Put(k, v) = new_adapter.migration_metadata(&table, &self.new, next)? else {
            return Err("evolution metadata required".into());
        };
        bounded_entry(&mut rows, &mut budget, k, v)?;
        source.scan_each(before, |key, raw| {
            if key.starts_with("row/") {
                let r: Row = decode(raw)?;
                let transformed = self.transform(&r)?;
                if key != row_key(r.id) || r.id >= next {
                    return Err("evolution row identity".into());
                }
                bounded_entry(&mut rows, &mut budget, key.into(), encode(&transformed)?)?;
                for (k, v) in entries(&self.new, &transformed) {
                    bounded_entry(&mut rows, &mut budget, k, v)?;
                }
            }
            Ok(())
        })?;
        let candidate = target.bulk_initial(&target.genesis()?, rows)?;
        self.verify_adapter_candidate(
            source,
            before,
            old_adapter,
            target,
            &candidate,
            new_adapter,
        )?;
        Ok(candidate)
    }
    fn verify_adapter_candidate(
        &self,
        source: &BTreeStore,
        before: &Pin,
        old_adapter: &Adapter,
        target: &BTreeStore,
        candidate: &Pin,
        new_adapter: &Adapter,
    ) -> Result<()> {
        if source.objects.store == target.objects.store {
            return Err("evolution store collision".into());
        }
        if old_adapter.evolution_schema() != self.old || new_adapter.evolution_schema() != self.new
        {
            return Err("evolution schema mismatch".into());
        }
        let old = Indexed { store: source };
        let new = Indexed { store: target };
        let (table, next) = old_adapter.evolution_binding(&old, before)?;
        if new_adapter.evolution_binding(&new, candidate)? != (table, next) {
            return Err("evolution allocator or table mismatch".into());
        }
        let (count, _) = old_adapter.migration_audit(&old, before, next)?;
        let indexes = index_count(&self.new);
        if new_adapter.migration_audit(&new, candidate, next)? != (count, count * indexes) {
            return Err("evolution audit mismatch".into());
        }
        source.scan_each(before, |k, v| {
            if k.starts_with("row/") {
                let r: Row = decode(v)?;
                let expected = self.transform(&r)?;
                if k != row_key(r.id)
                    || new.row(candidate, &self.new, r.id)?.as_ref() != Some(&expected)
                {
                    return Err("evolution record mismatch".into());
                }
            }
            Ok(())
        })?;
        Ok(())
    }
}

#[test]
fn schema_evolution_adapter_keeps_allocator_and_rules() {
    use super::un0_adapter::Op;
    use un0_core::Value;
    let root = std::env::temp_dir().join(format!(
        "un0-evolution-adapter-{:016x}",
        rand::random::<u64>()
    ));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let sp = root.join("source");
    let tp = root.join("target");
    fs::create_dir(&sp).unwrap();
    fs::create_dir(&tp).unwrap();
    let source = BTreeStore::open(&sp, [143; 16], &[144; 32]).unwrap();
    let target = BTreeStore::open(&tp, [145; 16], &[146; 32]).unwrap();
    let original = include_str!("../../../examples/inventory-page-adapter.un0");
    let changed = original
        .replace("quantity", "stock")
        .replace("\"locked:bool\")", "\"locked:bool\",\"enabled:bool\")");
    let a = Adapter::parse(original, &["quantity", "amount"]).unwrap();
    let b = Adapter::parse(&changed, &["stock", "amount", "enabled"]).unwrap();
    let old = a.evolution_schema();
    let new = b.evolution_schema();
    let plan = Evolution::new(
        old.clone(),
        new.clone(),
        vec![
            Column::Existing("name".into()),
            Column::Existing("quantity".into()),
            Column::Existing("unit_price".into()),
            Column::Existing("amount".into()),
            Column::Existing("locked".into()),
            Column::Default(Scalar::Bool(true)),
        ],
    )
    .unwrap();
    let t = Indexed { store: &source };
    let p0 = source.genesis().unwrap();
    let mut init = t.init_plan(&p0, &old).unwrap();
    init.push(a.migration_metadata("inventory", &old, 1).unwrap());
    let mut p = source.stage(&p0, init).unwrap();
    let values = || {
        vec![
            Value::Text("Cable".into()),
            Value::Int(2),
            Value::Int(300),
            Value::Int(0),
            Value::Bool(false),
        ]
    };
    for id in 1..=3 {
        let (got, changes) = a
            .plan(&t, &p, "alice", "editor", Op::Create(values()))
            .unwrap();
        assert_eq!(got, id);
        p = source.stage(&p, changes).unwrap();
    }
    let (_, changes) = a.plan(&t, &p, "alice", "owner", Op::Delete(3, 1)).unwrap();
    p = source.stage(&p, changes).unwrap();
    let (_, changes) = a
        .plan(&t, &p, "alice", "editor", Op::Update(1, 1, values()))
        .unwrap();
    p = source.stage(&p, changes).unwrap();
    let after = plan
        .adapter_candidate(&source, &p, &a, &target, &b)
        .unwrap();
    let n = Indexed { store: &target };
    assert_eq!(b.evolution_binding(&n, &after).unwrap().1, 4);
    assert_eq!(n.row(&after, &new, 1).unwrap().unwrap().revision, 2);
    assert!(n.row(&after, &new, 3).unwrap().is_none());
    let mut input = values();
    input.push(Value::Bool(true));
    assert!(
        b.plan(&n, &after, "alice", "viewer", Op::Create(input.clone()))
            .is_err()
    );
    let (id, changes) = b
        .plan(&n, &after, "alice", "editor", Op::Create(input))
        .unwrap();
    assert_eq!(id, 4);
    let newer = target.stage(&after, changes).unwrap();
    assert_eq!(
        n.row(&newer, &new, 4).unwrap().unwrap().values[3],
        Scalar::Int(600)
    );
    assert!(
        plan.verify_adapter_candidate(&source, &p, &a, &target, &newer, &b)
            .is_err()
    );
    plan.verify_adapter_candidate(&source, &p, &a, &target, &after, &b)
        .unwrap();
    assert_eq!(a.evolution_binding(&t, &p).unwrap().1, 4);

    let rp = root.join("reverse");
    fs::create_dir(&rp).unwrap();
    let reverse = BTreeStore::open(&rp, [158; 16], &[159; 32]).unwrap();
    // Update one existing row and delete another after the schema change.
    let mut updated = values();
    updated[1] = Value::Int(7);
    updated.push(Value::Bool(true));
    let (_, changes) = b
        .plan(&n, &newer, "alice", "editor", Op::Update(1, 2, updated))
        .unwrap();
    let live = target.stage(&newer, changes).unwrap();
    let (_, changes) = b
        .plan(&n, &live, "alice", "owner", Op::Delete(2, 1))
        .unwrap();
    let live = target.stage(&live, changes).unwrap();
    let back = plan
        .reverse_candidate(&target, &live, &b, &reverse, &a)
        .unwrap();
    let rt = Indexed { store: &reverse };
    assert_eq!(a.evolution_binding(&rt, &back).unwrap().1, 5);
    let r = rt.row(&back, &old, 1).unwrap().unwrap();
    assert_eq!(r.revision, 3);
    assert_eq!(r.values[1], Scalar::Int(7));
    assert_eq!(r.values[3], Scalar::Int(2100));
    assert!(rt.row(&back, &old, 2).unwrap().is_none());
    assert!(rt.row(&back, &old, 3).unwrap().is_none());
    assert_eq!(rt.row(&back, &old, 4).unwrap().unwrap().revision, 1);
    let mut extra = values();
    extra.push(Value::Bool(false));
    let (_, changes) = b
        .plan(&n, &live, "alice", "editor", Op::Update(4, 1, extra))
        .unwrap();
    let incompatible = target.stage(&live, changes).unwrap();
    assert!(
        plan.reverse_candidate(&target, &incompatible, &b, &reverse, &a)
            .is_err()
    );
    assert_eq!(a.evolution_binding(&t, &p).unwrap().1, 4);
    println!("D0S_REVERSE_SCHEMA_LIVE_CREATE_UPDATE_DELETE_PASS");
    println!("D0S_SCHEMA_EVOLUTION_ADAPTER_ALLOCATOR_PASS");
}

const EVOLUTION_RECEIPT: &str = "evolution/receipt/v1";
impl Evolution {
    fn receipt(
        &self,
        source: &BTreeStore,
        before: &Pin,
        target: &BTreeStore,
        after: &Pin,
    ) -> Result<String> {
        let columns: Vec<_> = self
            .columns
            .iter()
            .map(|c| match c {
                Column::Existing(n) => serde_json::json!({"existing":n}),
                Column::Default(v) => serde_json::json!({"default":v}),
            })
            .collect();
        encode(&serde_json::json!({
            "format":"D0S_SCHEMA_EVOLUTION_V1",
            "source_store":hex::encode(source.objects.store),"source_generation":before.generation,"source_digest":before.digest,
            "target_store":hex::encode(target.objects.store),"target_generation":after.generation,"target_digest":after.digest,
            "old_schema":self.old,"new_schema":self.new,"columns":columns
        }))
    }
    fn confirm(
        &self,
        source: &WitnessedPages<BTreeStore>,
        before: &Pin,
        a: &Adapter,
        target: &BTreeStore,
        after: &Pin,
        b: &Adapter,
        c: &WitnessedPages<BTreeStore>,
    ) -> Result<String> {
        if source.store.objects.store == c.store.objects.store
            || target.objects.store == c.store.objects.store
        {
            return Err("distinct evolution coordinator required".into());
        }
        if source.current()? != *before {
            return Err("evolution source head changed".into());
        }
        self.verify_adapter_candidate(&source.store, before, a, target, after, b)?;
        source
            .witness
            .verify(&WitnessedPages::<BTreeStore>::state(before))?;
        self.receipt(&source.store, before, target, after)
    }
    fn prepare_receipt(
        &self,
        source: &WitnessedPages<BTreeStore>,
        before: &Pin,
        a: &Adapter,
        target: &BTreeStore,
        after: &Pin,
        b: &Adapter,
        c: &WitnessedPages<BTreeStore>,
    ) -> Result<Head> {
        let receipt = self.confirm(source, before, a, target, after, b, c)?;
        let p = c.current()?;
        if p.generation != 0 || c.store.verify_all(&p)? != 0 {
            return Err("evolution coordinator not empty".into());
        }
        c.prepare(&p, vec![Mutation::Put(EVOLUTION_RECEIPT.into(), receipt)])
    }
    fn finish_receipt(
        &self,
        source: &WitnessedPages<BTreeStore>,
        before: &Pin,
        a: &Adapter,
        target: &BTreeStore,
        after: &Pin,
        b: &Adapter,
        c: &WitnessedPages<BTreeStore>,
    ) -> Result<Pin> {
        let receipt = self.confirm(source, before, a, target, after, b, c)?;
        let head = c.witness.head()?.ok_or("missing evolution head")?;
        let p = if let Some(pending) = &head.pending {
            let old = WitnessedPages::<BTreeStore>::pin(&pending.before)?;
            let new = WitnessedPages::<BTreeStore>::pin(&pending.after)?;
            if old.generation != 0
                || new.generation != 1
                || c.store.verify_all(&old)? != 0
                || c.store.verify_all(&new)? != 1
                || c.store.get(&new, EVOLUTION_RECEIPT)?.as_deref() != Some(receipt.as_str())
            {
                return Err("evolution pending receipt mismatch".into());
            }
            if source.current()? != *before {
                return Err("evolution source head changed".into());
            }
            c.resolve(&head, true)?
        } else {
            let p = WitnessedPages::<BTreeStore>::pin(&head.state)?;
            if p.generation != 1
                || c.store.verify_all(&p)? != 1
                || c.store.get(&p, EVOLUTION_RECEIPT)?.as_deref() != Some(receipt.as_str())
            {
                return Err("evolution committed receipt mismatch".into());
            }
            p
        };
        c.witness.verify(&WitnessedPages::<BTreeStore>::state(&p))?;
        if source.current()? != *before {
            return Err("source changed after receipt; no activation".into());
        }
        Ok(p)
    }
}

#[cfg(test)]
pub(crate) fn witness_evolution_probe(
    root: &Path,
    source_id: [u8; 16],
    source_binding: Binding,
    coordinator_id: [u8; 16],
    coordinator_binding: Binding,
    rollback_binding: Binding,
    live_binding: Binding,
) -> Result<()> {
    use super::un0_adapter::Op;
    use un0_core::Value;
    let source = WitnessedPages::open(
        BTreeStore::open(root, source_id, &[66; 32])?,
        source_binding.clone(),
    )?;
    let before = source.current()?;
    let original = include_str!("../../../examples/inventory-page-adapter.un0");
    let changed = original
        .replace("quantity", "stock")
        .replace("\"locked:bool\")", "\"locked:bool\",\"enabled:bool\")")
        .replace("  on post {","  on get {\n    let matched = select inventory where name == \"HTTPFixture\" and stock >= 1\n    rows matched\n  }\n  on post {");
    let a = Adapter::parse(original, &["quantity", "amount"])?;
    let b = Adapter::parse(&changed, &["stock", "amount", "by_name_stock=name+stock"])?;
    let plan = Evolution::new(
        a.evolution_schema(),
        b.evolution_schema(),
        vec![
            Column::Existing("name".into()),
            Column::Existing("quantity".into()),
            Column::Existing("unit_price".into()),
            Column::Existing("amount".into()),
            Column::Existing("locked".into()),
            Column::Default(Scalar::Bool(true)),
        ],
    )?;
    let tp = root.join("evolution-target");
    let cp = root.join("evolution-coordinator");
    fs::create_dir(&tp).map_err(|_| "target directory")?;
    fs::create_dir(&cp).map_err(|_| "coordinator directory")?;
    let target = BTreeStore::open(&tp, [147; 16], &[148; 32])?;
    let open = || {
        WitnessedPages::open(
            BTreeStore::open(&cp, coordinator_id, &[149; 32])?,
            coordinator_binding.clone(),
        )
    };
    let c = open()?;
    c.enroll()?;
    let after = plan.adapter_candidate(&source.store, &before, &a, &target, &b)?;
    let pending = plan.prepare_receipt(&source, &before, &a, &target, &after, &b, &c)?;
    assert!(
        plan.prepare_receipt(&source, &before, &a, &target, &after, &b, &c)
            .is_err()
    );
    let bad = target.stage(
        &after,
        vec![Mutation::Put("extra".into(), "unexpected".into())],
    )?;
    assert!(
        plan.finish_receipt(&source, &before, &a, &target, &bad, &b, &c)
            .is_err()
    );
    assert_eq!(c.witness.head()?.as_ref(), Some(&pending));
    drop(c);
    let c = open()?;
    let signed = plan.finish_receipt(&source, &before, &a, &target, &after, &b, &c)?;
    assert_eq!(
        plan.finish_receipt(&source, &before, &a, &target, &after, &b, &c)?,
        signed
    );
    let (_, changes) = a.plan(
        &Indexed {
            store: &source.store,
        },
        &before,
        "alice",
        "editor",
        Op::Create(vec![
            Value::Text("new".into()),
            Value::Int(1),
            Value::Int(2),
            Value::Int(0),
            Value::Bool(false),
        ]),
    )?;
    source.transact(&before, changes)?;
    assert!(
        plan.finish_receipt(&source, &before, &a, &target, &after, &b, &c)
            .is_err()
    );
    assert_eq!(c.current()?, signed);
    page_cutover::probe(
        root,
        &source,
        &plan,
        &a,
        &b,
        rollback_binding,
        live_binding,
        source_binding,
        &changed,
    )?;
    println!("D0S_SCHEMA_EVOLUTION_SIGNED_RECEIPT_RESTART_STALE_PASS");
    Ok(())
}

#[path = "page_cutover.rs"]
mod page_cutover;

#[cfg(test)]
pub(super) fn history_cutover_probe(
    root: &Path,
    source: &WitnessedPages<BTreeStore>,
    old: &Adapter,
    source_text: &str,
    history: &super::page_migration::VerifiedHistory,
    binding: Binding,
) -> Result<()> {
    page_cutover::probe_history(root, source, old, source_text, history, binding)
}

impl Evolution {
    // Reverse to a separate old-schema store. Added columns can only be
    // projected out when every value still equals the original typed default.
    fn reverse_row(&self, r: &Row) -> Result<Row> {
        check_row(&self.new, r)?;
        let mut slots = vec![None; self.old.fields.len()];
        for (column, value) in self.columns.iter().zip(&r.values) {
            match column {
                Column::Existing(name) => {
                    let i = self
                        .old
                        .fields
                        .iter()
                        .position(|f| &f.name == name)
                        .ok_or("reverse source field")?;
                    if slots[i].replace(value.clone()).is_some() {
                        return Err("reverse duplicate field".into());
                    }
                }
                Column::Default(default) => {
                    if value != default {
                        return Err("reverse would lose added column data".into());
                    }
                }
            }
        }
        let values = slots
            .into_iter()
            .map(|v| v.ok_or_else(|| "reverse missing column".into()))
            .collect::<Result<Vec<_>>>()?;
        let old = Row {
            id: r.id,
            revision: r.revision,
            values,
        };
        check_row(&self.old, &old)?;
        if self.transform(&old)? != *r {
            return Err("reverse roundtrip mismatch".into());
        }
        Ok(old)
    }
    fn reverse_candidate(
        &self,
        source: &BTreeStore,
        current: &Pin,
        new: &Adapter,
        destination: &BTreeStore,
        old: &Adapter,
    ) -> Result<Pin> {
        if source.objects.store == destination.objects.store {
            return Err("reverse store collision".into());
        }
        if old.evolution_schema() != self.old || new.evolution_schema() != self.new {
            return Err("reverse schema mismatch".into());
        }
        let t = Indexed { store: source };
        let (table, next) = new.evolution_binding(&t, current)?;
        let (count, _) = new.migration_audit(&t, current, next)?;
        let mut rows = Rows::new();
        let mut budget = 0usize;
        bounded_entry(
            &mut rows,
            &mut budget,
            SCHEMA_KEY.into(),
            encode(&self.old)?,
        )?;
        let Mutation::Put(k, v) = old.migration_metadata(&table, &self.old, next)? else {
            return Err("reverse metadata".into());
        };
        bounded_entry(&mut rows, &mut budget, k, v)?;
        source.scan_each(current, |k, v| {
            if k.starts_with("row/") {
                let r: Row = decode(v)?;
                let old_row = self.reverse_row(&r)?;
                if k != row_key(r.id) || r.id >= next {
                    return Err("reverse row identity".into());
                }
                bounded_entry(&mut rows, &mut budget, k.into(), encode(&old_row)?)?;
                for (k, v) in entries(&self.old, &old_row) {
                    bounded_entry(&mut rows, &mut budget, k, v)?;
                }
            }
            Ok(())
        })?;
        let p = destination.bulk_initial(&destination.genesis()?, rows)?;
        let d = Indexed { store: destination };
        let indexes = index_count(&self.old);
        if old.migration_audit(&d, &p, next)? != (count, count * indexes) {
            return Err("reverse count mismatch".into());
        }
        source.scan_each(current, |k, v| {
            if k.starts_with("row/") {
                let r: Row = decode(v)?;
                if d.row(&p, &self.old, r.id)?.as_ref() != Some(&self.reverse_row(&r)?) {
                    return Err("reverse row mismatch".into());
                }
            }
            Ok(())
        })?;
        Ok(p)
    }
}

#[cfg(feature = "d0s-v4-lab")]
pub(crate) use page_cutover::RuntimeBackend;

const EVOLUTION_MEMORY_BUDGET: usize = 32 * 1024 * 1024;
fn bounded_entry(rows: &mut Rows, budget: &mut usize, k: String, v: String) -> Result<()> {
    *budget = budget
        .checked_add(k.len() + v.len() + 128)
        .ok_or("evolution memory overflow")?;
    if *budget > EVOLUTION_MEMORY_BUDGET {
        return Err("evolution materialization memory quota".into());
    }
    if rows.insert(k, v).is_some() {
        return Err("evolution duplicate key".into());
    }
    Ok(())
}

#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) use page_cutover::multi_runtime_probe;
