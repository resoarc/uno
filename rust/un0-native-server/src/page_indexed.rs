//! Test-only schema-driven secondary index layer over V4 encrypted storage.
//! Owns the entire store; raw KV writes are not part of this table interface.
use super::*;
const SCHEMA_KEY: &str = "schema/v1";
const MAX_FIELDS: usize = 6;
const MAX_INDEXES: usize = 3;
const MAX_TEXT: usize = 256;
const MAX_INDEX_TEXT: usize = 96;
const SAFE_INT: i64 = 9007199254740991;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Int,
    Text,
    Bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Field {
    name: String,
    kind: Kind,
    indexed: bool,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Schema {
    fields: Vec<Field>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    composite: Vec<Composite>,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Composite {
    name: String,
    fields: Vec<String>,
}
fn index_count(s: &Schema) -> usize {
    s.fields.iter().filter(|f| f.indexed).count() + s.composite.len()
}
fn composite_fields<'a>(s: &'a Schema, c: &Composite) -> Result<Vec<(usize, &'a Field)>> {
    c.fields
        .iter()
        .map(|name| {
            s.fields
                .iter()
                .enumerate()
                .find(|(_, f)| &f.name == name)
                .ok_or_else(|| "unknown composite field".into())
        })
        .collect()
}
fn composite_prefix(c: &Composite) -> String {
    format!("idx/composite-{}/", c.name)
}
fn composite_values(c: &Composite, values: &[Scalar]) -> String {
    let mut key = composite_prefix(c);
    for v in values {
        key.push_str(&token(v));
        key.push('/');
    }
    key
}
fn composite_key(s: &Schema, c: &Composite, r: &Row) -> Result<String> {
    let values: Vec<_> = composite_fields(s, c)?
        .iter()
        .map(|(i, _)| r.values[*i].clone())
        .collect();
    Ok(format!("{}{:016x}", composite_values(c, &values), r.id))
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum Scalar {
    Int(i64),
    Text(String),
    Bool(bool),
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    id: u64,
    revision: u64,
    values: Vec<Scalar>,
}
enum Change {
    Create(u64, Vec<Scalar>),
    Update(u64, u64, Vec<Scalar>),
    Delete(u64, u64),
}
impl Change {
    fn id(&self) -> u64 {
        match self {
            Self::Create(id, _) | Self::Update(id, _, _) | Self::Delete(id, _) => *id,
        }
    }
}
fn encode<T: Serialize>(v: &T) -> Result<String> {
    serde_json::to_string(v).map_err(|_| "indexed encode".into())
}
fn decode<T: serde::de::DeserializeOwned + Serialize>(s: &str) -> Result<T> {
    let v = serde_json::from_str(s).map_err(|_| "indexed decode")?;
    if encode(&v)? != s {
        return Err("noncanonical indexed data".into());
    }
    Ok(v)
}
fn row_key(id: u64) -> String {
    format!("row/{id:016x}")
}
fn valid_id(id: u64) -> bool {
    id > 0
}
fn check_schema(s: &Schema) -> Result<()> {
    let mut names = BTreeSet::new();
    if s.fields.is_empty()
        || s.fields.len() > MAX_FIELDS
        || index_count(s) > MAX_INDEXES
        || s.fields.iter().any(|f| {
            f.name.is_empty()
                || f.name.len() > 32
                || !f
                    .name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                || !names.insert(&f.name)
        })
    {
        return Err("invalid indexed schema".into());
    }
    let mut index_names: BTreeSet<&str> = s
        .fields
        .iter()
        .filter(|f| f.indexed)
        .map(|f| f.name.as_str())
        .collect();
    let mut signatures = BTreeSet::new();
    for c in &s.composite {
        if c.name.is_empty()
            || c.name.len() > 32
            || !c
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || !index_names.insert(c.name.as_str())
            || !(2..=3).contains(&c.fields.len())
            || c.fields.iter().collect::<BTreeSet<_>>().len() != c.fields.len()
            || !signatures.insert(&c.fields)
        {
            return Err("invalid composite definition".into());
        }
        composite_fields(s, c)?;
    }
    Ok(())
}
fn check_scalar(f: &Field, v: &Scalar) -> Result<()> {
    match (&f.kind, v) {
        (Kind::Int, Scalar::Int(n)) if (-SAFE_INT..=SAFE_INT).contains(n) => Ok(()),
        (Kind::Text, Scalar::Text(t))
            if t.encode_utf16().count() <= MAX_TEXT
                && (!f.indexed || t.len() <= MAX_INDEX_TEXT) =>
        {
            Ok(())
        }
        (Kind::Bool, Scalar::Bool(_)) => Ok(()),
        _ => Err("indexed scalar type or quota".into()),
    }
}
fn check_row(s: &Schema, r: &Row) -> Result<()> {
    if !valid_id(r.id) || r.revision == 0 || r.values.len() != s.fields.len() {
        return Err("invalid indexed row".into());
    }
    for (f, v) in s.fields.iter().zip(&r.values) {
        check_scalar(f, v)?;
    }
    for c in &s.composite {
        for (i, _) in composite_fields(s, c)? {
            if matches!(&r.values[i],Scalar::Text(t) if t.len()>MAX_INDEX_TEXT) {
                return Err("composite text quota".into());
            }
        }
        if !valid_key(&composite_key(s, c, r)?) {
            return Err("composite key quota".into());
        }
    }
    Ok(())
}
fn token(v: &Scalar) -> String {
    match v {
        Scalar::Int(n) => format!("{:016x}", (*n as u64) ^ (1u64 << 63)),
        Scalar::Text(t) => hex::encode(t.as_bytes()),
        Scalar::Bool(b) => {
            if *b {
                "1".into()
            } else {
                "0".into()
            }
        }
    }
}
fn prefix(f: &Field) -> String {
    format!("idx/{}/", f.name)
}
fn value_prefix(f: &Field, v: &Scalar) -> String {
    format!("{}{}/", prefix(f), token(v))
}
fn index_key(f: &Field, v: &Scalar, id: u64) -> String {
    format!("{}{:016x}", value_prefix(f, v), id)
}
fn entries(s: &Schema, r: &Row) -> BTreeMap<String, String> {
    let mut result: BTreeMap<String, String> = s
        .fields
        .iter()
        .zip(&r.values)
        .filter(|(f, _)| f.indexed)
        .map(|(f, v)| (index_key(f, v, r.id), row_key(r.id)))
        .collect();
    for c in &s.composite {
        let key = composite_key(s, c, r).expect("validated composite schema and row");
        result.insert(key, row_key(r.id));
    }
    result
}
struct Indexed<'a> {
    store: &'a BTreeStore,
}
impl<'a> Indexed<'a> {
    fn schema(&self, p: &Pin) -> Result<Schema> {
        let raw = self
            .store
            .get(p, SCHEMA_KEY)?
            .ok_or("missing indexed schema")?;
        let s: Schema = decode(&raw)?;
        check_schema(&s)?;
        Ok(s)
    }
    fn init_plan(&self, p: &Pin, s: &Schema) -> Result<Vec<Mutation>> {
        check_schema(s)?;
        if self.store.root(p)?.is_some() {
            return Err("indexed store already initialized or not empty".into());
        }
        Ok(vec![Mutation::Put(SCHEMA_KEY.into(), encode(s)?)])
    }
    fn row(&self, p: &Pin, s: &Schema, id: u64) -> Result<Option<Row>> {
        if !valid_id(id) {
            return Err("invalid indexed id".into());
        }
        self.store
            .get(p, &row_key(id))?
            .map(|raw| {
                let r: Row = decode(&raw)?;
                check_row(s, &r)?;
                if r.id != id {
                    return Err("indexed row identity mismatch".into());
                }
                Ok(r)
            })
            .transpose()
    }
    fn plan(&self, p: &Pin, changes: Vec<Change>) -> Result<Vec<Mutation>> {
        let schema = self.schema(p)?;
        if changes.is_empty() || changes.len() > 64 {
            return Err("indexed batch quota".into());
        }
        let mut ids = BTreeSet::new();
        let mut mutations = Vec::new();
        for c in changes {
            let id = c.id();
            if !valid_id(id) || !ids.insert(id) {
                return Err("duplicate or invalid row id".into());
            }
            let old = self.row(p, &schema, id)?;
            let next = match c {
                Change::Create(_, values) => {
                    if old.is_some() {
                        return Err("row already exists".into());
                    }
                    Some(Row {
                        id,
                        revision: 1,
                        values,
                    })
                }
                Change::Update(_, rev, values) => {
                    let r = old.as_ref().ok_or("missing indexed row")?;
                    if r.revision != rev {
                        return Err("stale revision: indexed row".into());
                    }
                    Some(Row {
                        id,
                        revision: rev.checked_add(1).ok_or("indexed revision overflow")?,
                        values,
                    })
                }
                Change::Delete(_, rev) => {
                    if old.as_ref().ok_or("missing indexed row")?.revision != rev {
                        return Err("stale revision: indexed row".into());
                    }
                    None
                }
            };
            if let Some(r) = &next {
                check_row(&schema, r)?;
            }
            let before = old
                .as_ref()
                .map(|r| entries(&schema, r))
                .unwrap_or_default();
            let after = next
                .as_ref()
                .map(|r| entries(&schema, r))
                .unwrap_or_default();
            // Even retained entries must exist and refer to the old row.
            for (k, v) in &before {
                if self.store.get(p, k)?.as_ref() != Some(v) {
                    return Err("missing or incorrect old index".into());
                }
                if !after.contains_key(k) {
                    mutations.push(Mutation::Delete(k.clone()));
                }
            }
            for (k, v) in after {
                if !before.contains_key(&k) {
                    if self.store.get(p, &k)?.is_some() {
                        return Err("unexpected existing index".into());
                    }
                    mutations.push(Mutation::Put(k, v));
                }
            }
            mutations.push(match next {
                Some(r) => Mutation::Put(row_key(id), encode(&r)?),
                None => Mutation::Delete(row_key(id)),
            });
            if mutations.len() > 64 {
                return Err("indexed physical mutation quota".into());
            }
        }
        Ok(mutations)
    }
    fn stage(&self, p: &Pin, changes: Vec<Change>) -> Result<Pin> {
        self.store.stage(p, self.plan(p, changes)?)
    }
    fn query_composite(
        &self,
        p: &Pin,
        name: &str,
        eq: &[Scalar],
        lo: Option<&Scalar>,
        hi: Option<&Scalar>,
        limit: usize,
        cursor: Option<&Cursor>,
    ) -> Result<(Vec<Row>, Option<Cursor>)> {
        let s = self.schema(p)?;
        let c = s
            .composite
            .iter()
            .find(|c| c.name == name)
            .ok_or("unknown composite index")?;
        let fields = composite_fields(&s, c)?;
        if eq.len() > fields.len() || (eq.len() == fields.len() && (lo.is_some() || hi.is_some())) {
            return Err("invalid composite bounds".into());
        }
        let check = |f: &Field, v: &Scalar| -> Result<()> {
            check_scalar(f, v)?;
            if matches!(v,Scalar::Text(t) if t.len()>MAX_INDEX_TEXT) {
                return Err("composite query text quota".into());
            }
            Ok(())
        };
        for ((_, f), v) in fields.iter().zip(eq) {
            check(f, v)?;
        }
        let base = composite_values(c, eq);
        let bound = |v: &Scalar| -> Result<String> {
            let (_, f) = fields.get(eq.len()).ok_or("composite bound field")?;
            check(f, v)?;
            Ok(format!("{base}{}/", token(v)))
        };
        let lower = lo.map(bound).transpose()?.unwrap_or_else(|| base.clone());
        let upper = hi
            .map(bound)
            .transpose()?
            .unwrap_or_else(|| format!("{}0", &base[..base.len() - 1]));
        if !valid_key(&lower) || !valid_key(&upper) || lower >= upper {
            return Err("invalid composite interval".into());
        }
        let page = self
            .store
            .range(p, Some(&lower), Some(&upper), limit, cursor)?;
        let mut rows = vec![];
        for (k, reference) in page.rows {
            let id = u64::from_str_radix(
                reference
                    .strip_prefix("row/")
                    .ok_or("composite reference")?,
                16,
            )
            .map_err(|_| "composite id")?;
            let row = self.row(p, &s, id)?.ok_or("dangling composite reference")?;
            if reference != row_key(id) || k != composite_key(&s, c, &row)? {
                return Err("composite value mismatch".into());
            }
            rows.push(row);
        }
        Ok((rows, page.next))
    }
    // Exact value or half-open typed interval; text comparison is UTF-8 byte order.
    fn query(
        &self,
        p: &Pin,
        name: &str,
        lo: Option<&Scalar>,
        hi: Option<&Scalar>,
        equal: bool,
        limit: usize,
        cursor: Option<&Cursor>,
    ) -> Result<(Vec<Row>, Option<Cursor>)> {
        let s = self.schema(p)?;
        let (i, f) = s
            .fields
            .iter()
            .enumerate()
            .find(|(_, f)| f.name == name && f.indexed)
            .ok_or("unknown indexed field")?;
        for v in lo.into_iter().chain(hi) {
            check_scalar(f, v)?;
        }
        let (lower, upper) = if equal {
            let v = lo.ok_or("missing equality value")?;
            if hi.is_some() {
                return Err("invalid equality bounds".into());
            }
            let l = value_prefix(f, v);
            // slash (0x2f) -> 0 (0x30); exactly the encoded value prefix.
            let h = format!("{}0", &l[..l.len() - 1]);
            (l, h)
        } else {
            let l = lo.map(|v| value_prefix(f, v)).unwrap_or_else(|| prefix(f));
            let h = hi
                .map(|v| value_prefix(f, v))
                .unwrap_or_else(|| format!("idx/{}0", f.name));
            (l, h)
        };
        let page = self
            .store
            .range(p, Some(&lower), Some(&upper), limit, cursor)?;
        let mut rows = Vec::new();
        for (k, reference) in page.rows {
            let id = u64::from_str_radix(
                reference
                    .strip_prefix("row/")
                    .ok_or("bad index reference")?,
                16,
            )
            .map_err(|_| "bad index id")?;
            if reference != row_key(id) {
                return Err("noncanonical index reference".into());
            }
            let row = self.row(p, &s, id)?.ok_or("dangling index reference")?;
            if k != index_key(f, &row.values[i], id) {
                return Err("index value mismatch".into());
            }
            rows.push(row);
        }
        Ok((rows, page.next))
    }
    // Offline scrub of all logical entries, including extra or missing indexes.
    // Bounded by V4 full verification and a logical entry ceiling, not on hot reads.
    // Exact two-pass audit, bounded expected-index map. No point re-reads.
    fn audit_bulk(&self, p: &Pin, meta: Option<(&str, &str, u64)>) -> Result<(usize, usize)> {
        let s = self.schema(p)?;
        let mut expected = BTreeMap::new();
        let mut budget = 0usize;
        let mut records = 0usize;
        let mut meta_seen = false;
        let mut schema_seen = false;
        let count = self.store.scan_each(p, |k, v| {
            if k == SCHEMA_KEY {
                if schema_seen || v != encode(&s)? {
                    return Err("bulk audit schema mismatch".into());
                }
                schema_seen = true;
                return Ok(());
            }
            if let Some((name, value, _)) = meta {
                if k == name {
                    if meta_seen || v != value {
                        return Err("bulk audit metadata mismatch".into());
                    }
                    meta_seen = true;
                    return Ok(());
                }
            }
            if let Some(id) = k.strip_prefix("row/") {
                let id = u64::from_str_radix(id, 16).map_err(|_| "bulk audit row key")?;
                let r: Row = decode(v)?;
                check_row(&s, &r)?;
                if k != row_key(id) || r.id != id || meta.is_some_and(|(_, _, next)| id >= next) {
                    return Err("bulk audit row identity".into());
                }
                records += 1;
                for (key, val) in entries(&s, &r) {
                    budget = budget
                        .checked_add(key.len() + val.len() + 128)
                        .ok_or("bulk audit memory overflow")?;
                    if budget > 32 * 1024 * 1024 || expected.len() >= 100_000 {
                        return Err("bulk audit memory quota".into());
                    }
                    if expected.insert(key, val).is_some() {
                        return Err("bulk audit duplicate expected index".into());
                    }
                }
            } else if !k.starts_with("idx/") {
                return Err("bulk audit unexpected key".into());
            }
            Ok(())
        })?;
        let mut indexes = 0usize;
        let count2 = self.store.scan_each(p, |k, v| {
            if k.starts_with("idx/") {
                if expected.remove(k).as_deref() != Some(v) {
                    return Err("bulk audit unexpected index".into());
                }
                indexes += 1;
            }
            Ok(())
        })?;
        if count != count2
            || !schema_seen
            || meta_seen != meta.is_some()
            || !expected.is_empty()
            || count != records + indexes + 1 + usize::from(meta_seen)
            || indexes != records * index_count(&s)
        {
            return Err("bulk audit incomplete index".into());
        }
        Ok((records, indexes))
    }

    // Deterministic ID partitions; exact key/value comparison, no plaintext spool.
    // Each pass scans the same immutable pin. A skewed bucket fails closed rather
    // than silently dropping entries or relaxing the memory budget.
    fn audit_partitioned(
        &self,
        p: &Pin,
        meta: Option<(&str, &str, u64)>,
        parts: usize,
    ) -> Result<(usize, usize)> {
        if !(1..=64).contains(&parts) {
            return Err("audit partition quota".into());
        }
        let s = self.schema(p)?;
        let canonical_schema = encode(&s)?;
        let bucket = |id: u64| {
            (id.wrapping_mul(0x9e3779b97f4a7c15).rotate_right(32) % parts as u64) as usize
        };
        let mut total_rows = 0usize;
        let mut total_indexes = 0usize;
        let mut physical = None;
        for part in 0..parts {
            let mut expected = BTreeMap::new();
            let mut budget = 0usize;
            let mut records = 0usize;
            let mut schema_seen = false;
            let mut meta_seen = false;
            let count = self.store.scan_each(p, |k, v| {
                if k == SCHEMA_KEY {
                    if schema_seen || v != canonical_schema {
                        return Err("partition schema mismatch".into());
                    }
                    schema_seen = true;
                    return Ok(());
                }
                if let Some((name, value, _)) = meta {
                    if k == name {
                        if meta_seen || v != value {
                            return Err("partition metadata mismatch".into());
                        }
                        meta_seen = true;
                        return Ok(());
                    }
                }
                if let Some(id) = k.strip_prefix("row/") {
                    let id = u64::from_str_radix(id, 16).map_err(|_| "partition row key")?;
                    if k != row_key(id) || id == 0 || meta.is_some_and(|(_, _, next)| id >= next) {
                        return Err("partition row identity".into());
                    }
                    if bucket(id) != part {
                        return Ok(());
                    }
                    let r: Row = decode(v)?;
                    check_row(&s, &r)?;
                    if r.id != id {
                        return Err("partition row identity".into());
                    }
                    records += 1;
                    for (key, val) in entries(&s, &r) {
                        budget = budget
                            .checked_add(key.len() + val.len() + 128)
                            .ok_or("partition memory overflow")?;
                        if budget > 32 * 1024 * 1024 || expected.len() >= 100_000 {
                            return Err("partition memory quota; increase partitions".into());
                        }
                        if expected.insert(key, val).is_some() {
                            return Err("partition duplicate expected index".into());
                        }
                    }
                } else if !k.starts_with("idx/") {
                    return Err("partition unexpected key".into());
                }
                Ok(())
            })?;
            if !schema_seen || meta_seen != meta.is_some() || physical.is_some_and(|n| n != count) {
                return Err("partition scan mismatch".into());
            }
            physical = Some(count);
            let mut indexes = 0usize;
            let count2 = self.store.scan_each(p, |k, v| {
                if k.starts_with("idx/") {
                    let id = u64::from_str_radix(
                        v.strip_prefix("row/").ok_or("partition index reference")?,
                        16,
                    )
                    .map_err(|_| "partition index id")?;
                    if id == 0 || v != row_key(id) {
                        return Err("partition noncanonical index reference".into());
                    }
                    if bucket(id) == part {
                        if expected.remove(k).as_deref() != Some(v) {
                            return Err("partition unexpected index".into());
                        }
                        indexes += 1;
                    }
                }
                Ok(())
            })?;
            if count != count2 || !expected.is_empty() || indexes != records * index_count(&s) {
                return Err("partition incomplete index".into());
            }
            total_rows = total_rows
                .checked_add(records)
                .ok_or("partition rows overflow")?;
            total_indexes = total_indexes
                .checked_add(indexes)
                .ok_or("partition indexes overflow")?;
        }
        if physical != Some(total_rows + total_indexes + 1 + usize::from(meta.is_some())) {
            return Err("partition total mismatch".into());
        }
        Ok((total_rows, total_indexes))
    }

    fn audit(&self, p: &Pin) -> Result<(usize, usize)> {
        self.audit_with_meta(p, None)
    }
    fn audit_with_meta(&self, p: &Pin, meta: Option<(&str, &str, u64)>) -> Result<(usize, usize)> {
        let s = self.schema(p)?;
        let count = self.store.verify_all(p)?;
        let mut cursor = None;
        let mut records = 0usize;
        let mut indexes = 0usize;
        let mut meta_seen = false;
        loop {
            let page = self.store.range(p, None, None, 100, cursor.as_ref())?;
            for (k, v) in page.rows {
                if k == SCHEMA_KEY {
                    continue;
                }
                if let Some((name, expected, _)) = meta {
                    if k == name {
                        if meta_seen || v != expected {
                            return Err("invalid audit metadata".into());
                        }
                        meta_seen = true;
                        continue;
                    }
                }
                if let Some(t) = k.strip_prefix("row/") {
                    let id = u64::from_str_radix(t, 16).map_err(|_| "bad row key")?;
                    if k != row_key(id) {
                        return Err("noncanonical row key".into());
                    }
                    let r: Row = decode(&v)?;
                    check_row(&s, &r)?;
                    if r.id != id || meta.is_some_and(|(_, _, next)| id >= next) {
                        return Err("row key or allocation mismatch".into());
                    }
                    records += 1;
                    for (idx, val) in entries(&s, &r) {
                        if self.store.get(p, &idx)?.as_ref() != Some(&val) {
                            return Err("missing indexed entry".into());
                        }
                    }
                } else if k.starts_with("idx/") {
                    let id = u64::from_str_radix(
                        v.strip_prefix("row/").ok_or("bad index reference")?,
                        16,
                    )
                    .map_err(|_| "bad index id")?;
                    let r = self.row(p, &s, id)?.ok_or("dangling index")?;
                    if entries(&s, &r).get(&k) != Some(&v) {
                        return Err("unexpected index entry".into());
                    }
                    indexes += 1;
                } else {
                    return Err("unexpected indexed store key".into());
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        if meta_seen != meta.is_some()
            || records + indexes + 1 + usize::from(meta_seen) != count
            || indexes != records * index_count(&s)
        {
            return Err("index count mismatch".into());
        }
        Ok((records, indexes))
    }
}
#[cfg(test)]
fn sample_schema() -> Schema {
    Schema {
        composite: vec![],
        fields: vec![
            Field {
                name: "quantity".into(),
                kind: Kind::Int,
                indexed: true,
            },
            Field {
                name: "name".into(),
                kind: Kind::Text,
                indexed: true,
            },
            Field {
                name: "active".into(),
                kind: Kind::Bool,
                indexed: true,
            },
            Field {
                name: "note".into(),
                kind: Kind::Text,
                indexed: false,
            },
        ],
    }
}
#[cfg(test)]
fn sample_values(n: i64, name: &str, active: bool) -> Vec<Scalar> {
    vec![
        Scalar::Int(n),
        Scalar::Text(name.into()),
        Scalar::Bool(active),
        Scalar::Text("note".into()),
    ]
}
#[cfg(test)]
pub(crate) fn witness_index_probe(root: &Path, id: [u8; 16], binding: Binding) -> Result<()> {
    let w = WitnessedPages::open(BTreeStore::open(root, id, &[65; 32])?, binding)?;
    let p0 = w.enroll()?;
    let t = Indexed { store: &w.store };
    let p1 = w.transact(&p0, t.init_plan(&p0, &sample_schema())?)?;
    let p2 = w.transact(
        &p1,
        t.plan(
            &p1,
            vec![
                Change::Create(1, sample_values(10, "USB", true)),
                Change::Create(2, sample_values(10, "LAN", false)),
            ],
        )?,
    )?;
    assert_eq!(t.audit(&p2)?, (2, 6));
    let (rows, cursor) = t.query(&p2, "quantity", Some(&Scalar::Int(10)), None, true, 1, None)?;
    assert_eq!(rows[0].id, 1);
    assert!(cursor.is_some());
    w.witness
        .verify(&WitnessedPages::<BTreeStore>::state(&p2))?;
    let pending = w.prepare(
        &p2,
        t.plan(
            &p2,
            vec![
                Change::Update(1, 1, sample_values(-3, "USB", false)),
                Change::Delete(2, 1),
            ],
        )?,
    )?;
    assert!(w.current().is_err());
    let p3 = w.resolve(&pending, true)?;
    assert!(
        t.query(
            &p3,
            "quantity",
            Some(&Scalar::Int(10)),
            None,
            true,
            1,
            cursor.as_ref()
        )
        .is_err()
    );
    assert_eq!(t.audit(&p3)?, (1, 3));
    assert_eq!(
        t.query(
            &p3,
            "quantity",
            Some(&Scalar::Int(-3)),
            None,
            true,
            10,
            None
        )?
        .0[0]
            .revision,
        2
    );
    assert!(
        t.query(
            &p3,
            "quantity",
            Some(&Scalar::Int(10)),
            None,
            true,
            10,
            None
        )?
        .0
        .is_empty()
    );
    w.witness
        .verify(&WitnessedPages::<BTreeStore>::state(&p3))?;
    println!("D0S_AUTO_INDEX_WITNESS_ATOMIC_PASS");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let p =
                std::env::temp_dir().join(format!("un0-indexed-{:016x}", rand::random::<u64>()));
            fs::create_dir(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn schema_driven_index_lifecycle() {
        let f = Fixture::new();
        let store = BTreeStore::open(&f.0, [101; 16], &[102; 32]).unwrap();
        let t = Indexed { store: &store };
        let schema = sample_schema();
        let p0 = store.genesis().unwrap();
        let p1 = store
            .stage(&p0, t.init_plan(&p0, &schema).unwrap())
            .unwrap();
        assert!(t.init_plan(&p1, &schema).is_err());
        let mut p = p1.clone();
        for batch in 0..16 {
            p = t
                .stage(
                    &p,
                    (batch * 16 + 1..=batch * 16 + 16)
                        .map(|id| {
                            Change::Create(
                                id,
                                sample_values(
                                    (id % 11) as i64 - 5,
                                    if id % 2 == 0 { "USB" } else { "USB-C" },
                                    id % 3 == 0,
                                ),
                            )
                        })
                        .collect(),
                )
                .unwrap();
        }
        assert_eq!(t.audit(&p).unwrap(), (256, 768));
        let mut ids = Vec::new();
        let mut cur = None;
        loop {
            let (rows, next) = t
                .query(
                    &p,
                    "quantity",
                    Some(&Scalar::Int(-2)),
                    Some(&Scalar::Int(3)),
                    false,
                    13,
                    cur.as_ref(),
                )
                .unwrap();
            ids.extend(rows.into_iter().map(|r| r.id));
            cur = next;
            if cur.is_none() {
                break;
            }
        }
        let mut expected = (1..=256u64)
            .filter(|id| (-2..3).contains(&((*id % 11) as i64 - 5)))
            .collect::<Vec<_>>();
        expected.sort_by_key(|id| ((*id % 11) as i64 - 5, *id));
        assert_eq!(ids, expected);
        let (rows, cursor) = t
            .query(
                &p,
                "name",
                Some(&Scalar::Text("USB".into())),
                None,
                true,
                100,
                None,
            )
            .unwrap();
        assert_eq!(rows.len(), 100);
        assert!(rows.iter().all(|r| r.id % 2 == 0));
        assert_eq!(
            t.query(
                &p,
                "name",
                Some(&Scalar::Text("USB".into())),
                None,
                true,
                100,
                cursor.as_ref()
            )
            .unwrap()
            .0
            .len(),
            28
        );
        assert!(t.query(&p, "note", None, None, false, 10, None).is_err());
        assert!(
            t.query(
                &p,
                "quantity",
                Some(&Scalar::Text("10".into())),
                None,
                true,
                10,
                None
            )
            .is_err()
        );
        let old = t.row(&p, &schema, 2).unwrap().unwrap();
        assert_eq!(old.revision, 1);
        assert!(
            t.stage(&p, vec![Change::Update(2, 2, sample_values(90, "x", true))])
                .is_err()
        );
        assert!(
            t.stage(&p, vec![Change::Create(2, sample_values(90, "x", true))])
                .is_err()
        );
        assert!(
            t.stage(
                &p,
                vec![Change::Update(
                    2,
                    1,
                    sample_values(90, &"x".repeat(97), true)
                )]
            )
            .is_err()
        );
        assert!(
            t.stage(
                &p,
                vec![
                    Change::Update(2, 1, sample_values(90, "x", true)),
                    Change::Delete(999, 1)
                ]
            )
            .is_err()
        );
        assert_eq!(t.audit(&p).unwrap(), (256, 768));
        let p2 = t
            .stage(
                &p,
                vec![
                    Change::Update(2, 1, sample_values(90, "HDMI", true)),
                    Change::Delete(3, 1),
                ],
            )
            .unwrap();
        assert_eq!(t.audit(&p2).unwrap(), (255, 765));
        assert_eq!(
            t.query(
                &p2,
                "quantity",
                Some(&Scalar::Int(90)),
                None,
                true,
                10,
                None
            )
            .unwrap()
            .0[0]
                .id,
            2
        );
        assert!(
            t.query(
                &p2,
                "name",
                Some(&Scalar::Text("USB".into())),
                None,
                true,
                100,
                cursor.as_ref()
            )
            .is_err()
        );
        assert_eq!(t.row(&p, &schema, 2).unwrap().unwrap(), old);
        assert_eq!(t.row(&p2, &schema, 2).unwrap().unwrap().revision, 2);
        let bool_rows = t
            .query(
                &p2,
                "active",
                Some(&Scalar::Bool(true)),
                None,
                true,
                100,
                None,
            )
            .unwrap()
            .0;
        assert!(bool_rows.iter().all(|r| r.values[2] == Scalar::Bool(true)));
        drop(store);
        let store = BTreeStore::open(&f.0, [101; 16], &[102; 32]).unwrap();
        let t = Indexed { store: &store };
        assert_eq!(t.audit(&p2).unwrap(), (255, 765));
        println!("D0S_AUTO_INDEX_256_ROWS_768_ENTRIES_PASS");
    }
    #[test]
    fn index_scrub_detects_missing_extra_and_wrong_reference() {
        let f = Fixture::new();
        let store = BTreeStore::open(&f.0, [103; 16], &[104; 32]).unwrap();
        let t = Indexed { store: &store };
        let schema = sample_schema();
        let p0 = store.genesis().unwrap();
        let p1 = store
            .stage(&p0, t.init_plan(&p0, &schema).unwrap())
            .unwrap();
        let p2 = t
            .stage(
                &p1,
                vec![
                    Change::Create(1, sample_values(5, "a", true)),
                    Change::Create(2, sample_values(5, "a", false)),
                ],
            )
            .unwrap();
        let k = index_key(&schema.fields[0], &Scalar::Int(5), 1);
        let missing = store.stage(&p2, vec![Mutation::Delete(k.clone())]).unwrap();
        assert!(t.audit(&missing).is_err());
        assert!(
            t.stage(
                &missing,
                vec![Change::Update(1, 1, sample_values(6, "a", true))]
            )
            .is_err()
        );
        let wrong = store
            .stage(&p2, vec![Mutation::Put(k.clone(), row_key(2))])
            .unwrap();
        assert!(t.audit(&wrong).is_err());
        assert!(
            t.query(
                &wrong,
                "quantity",
                Some(&Scalar::Int(5)),
                None,
                true,
                10,
                None
            )
            .is_err()
        );
        let extra = store
            .stage(
                &p2,
                vec![Mutation::Put(
                    index_key(&schema.fields[0], &Scalar::Int(6), 1),
                    row_key(1),
                )],
            )
            .unwrap();
        assert!(t.audit(&extra).is_err());
        assert!(
            t.query(
                &extra,
                "quantity",
                Some(&Scalar::Int(6)),
                None,
                true,
                10,
                None
            )
            .is_err()
        );
        assert_eq!(t.audit(&p2).unwrap(), (2, 6));
        println!("D0S_AUTO_INDEX_SCRUB_CORRUPT_LOGIC_PASS");
    }
}

// A narrow UN0 adapter: one native table, POST business rules, trusted role
// supplied by the caller. No HTTP, multi-table intents, GET handlers or SQL.
mod un0_adapter {
    use super::*;
    use un0_core::server::{
        ServerContext, execute_server_handler_for_table, validate_table_handlers_with_catalogs,
    };
    use un0_core::{Expr, FieldKind, Statement, Value};
    const META: &str = "meta/un0/v1";
    const MAX_ID: u64 = u32::MAX as u64;
    #[derive(Serialize, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Meta {
        source_hash: String,
        table: String,
        next: u64,
    }
    pub(super) struct Adapter {
        source: String,
        source_hash: String,
        table: String,
        schema: Schema,
        roles: [u8; 3],
        get_view: Option<(String,un0_core::Query)>,
    }
    pub(super) enum Op {
        Create(Vec<Value>),
        Update(u64, u64, Vec<Value>),
        Delete(u64, u64),
    }
    fn rank(role: &str) -> u8 {
        match role {
            "viewer" => 1,
            "editor" => 2,
            "owner" => 3,
            _ => 0,
        }
    }
    fn scalar(v: Value) -> Result<Scalar> {
        match v {
            Value::Int(n) => Ok(Scalar::Int(n)),
            Value::Text(s) => Ok(Scalar::Text(s)),
            Value::Bool(b) => Ok(Scalar::Bool(b)),
            _ => Err("unsupported UN0 field".into()),
        }
    }
    fn value(v: Scalar) -> Value {
        match v {
            Scalar::Int(n) => Value::Int(n),
            Scalar::Text(s) => Value::Text(s),
            Scalar::Bool(b) => Value::Bool(b),
        }
    }
    impl Adapter {
        pub(super) fn parse(source: &str, indexes: &[&str]) -> Result<Self> {
            Self::parse_selected(source,indexes,None)
        }
        pub(super) fn parse_selected(source:&str,indexes:&[&str],selected:Option<&str>)->Result<Self>{
            let body=crate::project::source_body(source,false)?;
            let ast=un0_core::parse(&body)?;
            if ast.iter().any(|s|!matches!(s,Statement::Table(..)|Statement::Function(_))){
                return Err("mixed adapter declarations".into());
            }
            let mut names=BTreeSet::new();
            let mut routes=BTreeSet::new();
            let mut found=None;
            for item in &ast{
                let Statement::Table(name,Expr::RecordSchema(defs),statements)=item else{continue;};
                if name=="sys"||!names.insert(name)||names.len()>8{return Err("duplicate or invalid adapter table".into());}
                let rs:Vec<_>=statements.iter().filter_map(|s|match s{Statement::Route(r)=>Some(r),_=>None}).collect();
                if rs.len()!=1||!routes.insert(rs[0]){return Err("duplicate or missing adapter route".into());}
                if selected.is_none_or(|n|n==name){
                    if found.replace((name,defs,statements)).is_some(){return Err("explicit adapter table selection required".into());}
                }
            }
            let (name,defs,statements)=found.ok_or("native table required")?;
            let fields = un0_core::parse_record_schema(defs)?.fields;
            let declared:Vec<String>=statements.iter().filter_map(|stmt|match stmt{
                Statement::Index(name,fields)=>Some(if fields.len()==1&&fields[0]==*name{name.clone()}else{format!("{name}={}",fields.join("+"))}),
                _=>None,
            }).collect();
            if !declared.is_empty()&&!indexes.is_empty(){return Err("choose source index declarations or config indexes, not both".into());}
            let declared_refs:Vec<&str>=declared.iter().map(String::as_str).collect();
            let indexes=if declared.is_empty(){indexes}else{declared_refs.as_slice()};
            let mut index_set = BTreeSet::new();
            let mut composite = Vec::new();
            for spec in indexes {
                if let Some((name, parts)) = spec.split_once('=') {
                    composite.push(Composite {
                        name: name.into(),
                        fields: parts.split('+').map(str::to_owned).collect(),
                    });
                } else if !index_set.insert(*spec) || !fields.iter().any(|f| f.name == *spec) {
                    return Err("unknown or duplicate index field".into());
                }
            }
            let schema = Schema {
                composite,
                fields: fields
                    .iter()
                    .map(|f| Field {
                        name: f.name.clone(),
                        kind: match f.kind {
                            FieldKind::Text => Kind::Text,
                            FieldKind::Int => Kind::Int,
                            FieldKind::Bool => Kind::Bool,
                        },
                        indexed: index_set.contains(f.name.as_str()),
                    })
                    .collect(),
            };
            check_schema(&schema)?;
            let mut route = false;
            let mut page = false;
            let mut roles = [0; 3];
            let mut get_view=None;
            for stmt in statements {
                match stmt {
                    Statement::Route(path) if !route => {
                        let seg = path.strip_prefix('/').ok_or("invalid adapter route")?;
                        if seg.is_empty()
                            || seg.len() > 32
                            || !seg.as_bytes()[0].is_ascii_lowercase()
                            || !seg.bytes().all(|c| {
                                c.is_ascii_lowercase() || c.is_ascii_digit() || b"_-".contains(&c)
                            })
                            || matches!(seg, "auth" | "health")
                        {
                            return Err("invalid adapter route".into());
                        }
                        route = true;
                    }
                    Statement::Page(Expr::Literal(Value::Text(t)))
                        if !page && !t.is_empty() && t.encode_utf16().count() <= 128 =>
                    {
                        page = true
                    }
                    Statement::Permit(action, role) => {
                        let i = match action.as_str() {
                            "read" => 0,
                            "write" => 1,
                            "delete" => 2,
                            _ => return Err("unknown adapter permission".into()),
                        };
                        if roles[i] != 0 || rank(role) == 0 {
                            return Err("invalid adapter permission".into());
                        }
                        roles[i] = rank(role);
                    }
                    Statement::Index(_,_)=>{},
                    Statement::On(method, stmts) if method=="get"=>{
                        let [Statement::Select(alias,query),Statement::Rows(display)]=stmts.as_slice() else{
                            return Err("V4 GET requires one indexed SELECT followed by rows".into());
                        };
                        if get_view.is_some()||alias!=display||query.table!=*name||(query.join.is_none()&&query.order.is_some()){
                            return Err("invalid V4 GET query declaration".into());
                        }
                        get_view=Some((alias.clone(),query.clone()));
                    }
                    Statement::On(method, stmts) if method == "post" => {
                        if !un0_core::server::named_writes(stmts)?.is_empty() {
                            return Err("cross-table writes unsupported".into());
                        }
                    }
                    _ => return Err("unsupported adapter table declaration".into()),
                }
            }
            if !route || roles.contains(&0) || roles[0] > roles[1] || roles[1] > roles[2] {
                return Err("invalid adapter policy".into());
            }
            let mut read_catalog=BTreeMap::from([(name.clone(),fields.clone())]);
            if let Some((_,query))=&get_view{if let Some(j)=&query.join{
                if j.table==*name{return Err("self JOIN denied".into());}
                let (defs,body)=ast.iter().find_map(|s|match s{Statement::Table(n,Expr::RecordSchema(defs),body) if n==&j.table=>Some((defs,body)),_=>None}).ok_or("unknown JOIN table")?;
                let levels:Vec<_>=body.iter().filter_map(|s|match s{Statement::Permit(a,r) if a=="read"=>Some(rank(r)),_=>None}).collect();
                if levels.len()!=1||levels[0]==0||levels[0]>roles[0]{return Err("JOIN target read policy denied".into());}
                read_catalog.insert(j.table.clone(),un0_core::parse_record_schema(defs)?.fields);
            }}
            validate_table_handlers_with_catalogs(
                name,
                &fields,
                statements,
                &read_catalog,
                &BTreeMap::new(),
            )?;
            let adapter=Self {
                source: body,
                source_hash: hash(source.as_bytes()),
                table: name.clone(),
                schema,
                roles,
                get_view,
            };
            if let Some((_,q))=&adapter.get_view{if q.join.is_none(){adapter.compile_indexed(q)?;}}
            Ok(adapter)
        }

        #[cfg(feature = "d0s-v4-lab")]
        pub(super) fn runtime_authorize_read(&self,role:&str)->Result<()>{
            if rank(role)<self.roles[0]{return Err("adapter read denied".into());}
            Ok(())
        }
        #[cfg(feature="d0s-v4-lab")]
        pub(super) fn runtime_rows(
            &self,
            t: &Indexed<'_>,
            p: &Pin,
            role: &str,
            after: u32,
            query: &str,
        ) -> Result<(Vec<crate::app::PublicRow>, Option<u32>)> {
            if rank(role) < self.roles[0] {
                return Err("adapter read denied".into());
            }
            let m = self.meta(t, p)?;
            let mut rows = vec![];
            let mut more = false;
            let lower = query.to_lowercase();
            t.store.scan_each(p,|k,v|{
                if k.starts_with("row/"){
                    let r:Row=decode(v)?;
                    if r.id>=m.next||k!=row_key(r.id)||r.id>MAX_ID||r.revision>u32::MAX as u64{return Err("lab HTTP identity quota".into());}
                    if r.id<=u64::from(after)||(!lower.is_empty()&&!r.values.iter().any(|v|matches!(v,Scalar::Text(s) if s.to_lowercase().contains(&lower)))){return Ok(());}
                    if rows.len()==100{more=true;return Ok(());}
                    rows.push(crate::app::PublicRow{id:r.id as u32,revision:r.revision as u32,values:r.values.into_iter().map(value).collect()});
                }
                Ok(())
            })?;
            let next = if more {
                rows.last().map(|r| r.id)
            } else {
                None
            };
            Ok((rows, next))
        }
        #[cfg(feature = "d0s-v4-lab")]
        pub(super) fn runtime_source_matches(&self, source: &str) -> bool {
            self.source_hash == hash(source.as_bytes())
        }
        pub(super) fn table_name(&self)->&str{&self.table}

        // Compile a restricted native SELECT predicate to an exact composite
        // range. No partial predicate, implicit fallback, JOIN, or sort.
        fn compile_indexed(&self,query:&un0_core::Query)->Result<(String,Vec<Scalar>,Option<Scalar>,Option<Scalar>)>{
            use un0_core::Predicate;
            fn flatten(p:&Predicate,out:&mut BTreeMap<String,Vec<(String,Scalar)>>,depth:usize,count:&mut usize)->Result<()>{
                if depth>8||*count>8{return Err("indexed predicate quota".into());}
                match p{
                    Predicate::And(a,b)=>{flatten(a,out,depth+1,count)?;flatten(b,out,depth+1,count)},
                    Predicate::Compare(field,op,v)=>{
                        *count+=1;
                        if *count>8{return Err("indexed comparison quota".into());}
                        out.entry(field.clone()).or_default().push((op.clone(),scalar(v.clone())?));
                        Ok(())
                    }
                    _=>Err("indexed predicate requires AND comparisons".into()),
                }
            }
            if query.table!=self.table||(query.join.is_none()&&query.order.is_some()){return Err("indexed SELECT target or clause unsupported".into());}
            let mut predicates=BTreeMap::new();
            flatten(query.filter.as_ref().ok_or("indexed SELECT requires WHERE")?,&mut predicates,0,&mut 0)?;
            for c in &self.schema.composite{
                let mut remaining=predicates.clone();
                let mut eq=vec![];
                let(mut lo,mut hi)=(None,None);
                let mut compatible=true;
                for field in &c.fields{
                    let Some(conditions)=remaining.remove(field) else{break;};
                    if conditions.len()==1&&matches!(conditions[0].0.as_str(),"="|"=="){
                        eq.push(conditions[0].1.clone());
                    }else{
                        // UN0 text comparison uses UTF16, while physical tokens
                        // are UTF8. Range pushdown is integer-only.
                        for(op,v)in conditions{
                            match(op.as_str(),v){
                                (">=",v@Scalar::Int(_)) if lo.is_none()=>lo=Some(v),
                                ("<",v@Scalar::Int(_)) if hi.is_none()=>hi=Some(v),
                                _=>{compatible=false;break;}
                            }
                        }
                        break;
                    }
                }
                if compatible&&remaining.is_empty()&&(!eq.is_empty()||lo.is_some()||hi.is_some()){
                    let fields=composite_fields(&self.schema,c)?;
                    for ((_,f),v) in fields.iter().zip(&eq){check_scalar(f,v)?;if matches!(v,Scalar::Text(t) if t.len()>MAX_INDEX_TEXT){return Err("composite query text quota".into());}}
                    if let Some((_,f))=fields.get(eq.len()){for v in lo.iter().chain(hi.iter()){check_scalar(f,v)?;}}
                    if let (Some(Scalar::Int(l)),Some(Scalar::Int(h)))=(&lo,&hi){if l>=h{return Err("invalid indexed interval".into());}}
                    return Ok((c.name.clone(),eq,lo,hi));
                }
            }
            Err("no exact composite index for SELECT".into())
        }
        pub(super) fn select_indexed(&self,t:&Indexed<'_>,p:&Pin,role:&str,query:&un0_core::Query,limit:usize,cursor:Option<&Cursor>)->Result<(Vec<Row>,Option<Cursor>)>{
            let(name,eq,lo,hi)=self.compile_indexed(query)?;
            self.named_index_query(t,p,role,&name,&eq,lo.as_ref(),hi.as_ref(),limit,cursor)
        }
        #[cfg(feature="d0s-v4-lab")]
        pub(super) fn runtime_view(&self,t:&Indexed<'_>,p:&Pin,role:&str)->Result<Option<(String,un0_core::RecordSet)>>{
            let Some((alias,query))=&self.get_view else{return Ok(None)};
            if query.join.is_some(){return Err("JOIN requires two verified roots".into());}
            let (rows,next)=self.select_indexed(t,p,role,query,100,None)?;
            if next.is_some(){return Err("indexed GET view exceeds 100 rows; narrow WHERE".into());}
            let fields=self.schema.fields.iter().map(|f|un0_core::FieldDef{name:f.name.clone(),kind:match f.kind{Kind::Text=>FieldKind::Text,Kind::Int=>FieldKind::Int,Kind::Bool=>FieldKind::Bool}}).collect();
            let rows=rows.into_iter().map(|r|Ok(un0_core::GenericRecord{id:u32::try_from(r.id).map_err(|_|"GET row ID quota")?,values:r.values.into_iter().map(value).collect()})).collect::<Result<Vec<_>>>()?;
            Ok(Some((alias.clone(),un0_core::RecordSet{fields,rows,next_id:0})))
        }

        #[cfg(feature="d0s-v4-lab")]
        pub(super) fn join_view(&self)->Option<(&str,&un0_core::Query)>{
            self.get_view.as_ref().filter(|(_,q)|q.join.is_some()).map(|(n,q)|(n.as_str(),q))
        }
        #[cfg(feature="d0s-v4-lab")]
        pub(super) fn runtime_snapshot(&self,t:&Indexed<'_>,p:&Pin,role:&str)->Result<un0_core::RecordSet>{
            if rank(role)<self.roles[0]{return Err("JOIN read denied".into());}
            let m=self.meta(t,p)?;
            let mut rows=vec![];
            let mut budget=0usize;
            t.store.scan_each(p,|k,v|{
                if k.starts_with("row/"){
                    budget=budget.checked_add(v.len()+256).ok_or("JOIN memory overflow")?;
                    if budget>4*1024*1024||rows.len()>=4096{return Err("JOIN input budget".into());}
                    let r:Row=decode(v)?;
                    if k!=row_key(r.id)||r.id>=m.next{return Err("JOIN row identity".into());}
                    check_row(&self.schema,&r)?;
                    rows.push(un0_core::GenericRecord{id:u32::try_from(r.id).map_err(|_|"JOIN row ID")?,values:r.values.into_iter().map(value).collect()});
                }
                Ok(())
            })?;
            let fields=self.schema.fields.iter().map(|f|un0_core::FieldDef{name:f.name.clone(),kind:match f.kind{Kind::Text=>FieldKind::Text,Kind::Int=>FieldKind::Int,Kind::Bool=>FieldKind::Bool}}).collect();
            Ok(un0_core::RecordSet{fields,rows,next_id:0})
        }

        #[cfg(feature="d0s-v4-lab")]
        pub(super) fn runtime_field_defs(&self)->Vec<un0_core::FieldDef>{
            self.schema.fields.iter().map(|f|un0_core::FieldDef{name:f.name.clone(),kind:match f.kind{Kind::Text=>FieldKind::Text,Kind::Int=>FieldKind::Int,Kind::Bool=>FieldKind::Bool}}).collect()
        }
        #[cfg(feature="d0s-v4-lab")]
        pub(super) fn supports_join_lookup(&self,field:&str)->bool{
            self.schema.fields.iter().any(|f|f.name==field&&f.indexed)||
                self.schema.composite.iter().any(|c|c.fields.first().is_some_and(|n|n==field))
        }
        #[cfg(feature="d0s-v4-lab")]
        pub(super) fn runtime_join_lookup(&self,t:&Indexed<'_>,p:&Pin,role:&str,field:&str,key:&Value)->Result<Vec<un0_core::GenericRecord>>{
            if rank(role)<self.roles[0]{return Err("JOIN read denied".into());}
            let m=self.meta(t,p)?;
            let f=self.schema.fields.iter().find(|f|f.name==field).ok_or("JOIN key field")?;
            let key=scalar(key.clone())?;
            if !self.supports_join_lookup(field){return Err("JOIN lookup index absent".into());}
            // An indexed right text value cannot exceed the index byte quota.
            // A longer valid left text key therefore has no matching right row.
            if matches!((&f.kind,&key),(Kind::Text,Scalar::Text(s)) if s.len()>MAX_INDEX_TEXT){return Ok(vec![]);}
            check_scalar(f,&key)?;
            let composite=self.schema.composite.iter().find(|c|c.fields.first().is_some_and(|n|n==field));
            let mut cursor=None;
            let mut rows=vec![];
            let mut budget=0usize;
            loop{
                let (page,next)=if f.indexed{t.query(p,field,Some(&key),None,true,100,cursor.as_ref())?}
                    else{t.query_composite(p,&composite.ok_or("JOIN composite missing")?.name,std::slice::from_ref(&key),None,None,100,cursor.as_ref())?};
                for r in page{
                    budget=budget.checked_add(encode(&r)?.len()+256).ok_or("JOIN lookup memory overflow")?;
                    if budget>4*1024*1024||rows.len()>=4096||r.id>=m.next{return Err("JOIN lookup budget or identity".into());}
                    rows.push(un0_core::GenericRecord{id:u32::try_from(r.id).map_err(|_|"JOIN row ID")?,values:r.values.into_iter().map(value).collect()});
                }
                if next.is_none(){break;}
                cursor=next;
            }
            Ok(rows)
        }
        pub(super) fn named_index_query(&self,t:&Indexed<'_>,p:&Pin,role:&str,name:&str,eq:&[Scalar],lo:Option<&Scalar>,hi:Option<&Scalar>,limit:usize,cursor:Option<&Cursor>)->Result<(Vec<Row>,Option<Cursor>)>{
            if rank(role)<self.roles[0]{return Err("adapter read denied".into());}
            let m=self.meta(t,p)?;
            let (rows,next)=t.query_composite(p,name,eq,lo,hi,limit,cursor)?;
            if rows.iter().any(|r|r.id>=m.next){return Err("adapter query allocator mismatch".into());}
            Ok((rows,next))
        }
        pub(super) fn evolution_binding(&self, t: &Indexed<'_>, p: &Pin) -> Result<(String, u64)> {
            let m = self.meta(t, p)?;
            Ok((m.table, m.next))
        }
        pub(super) fn evolution_schema(&self) -> Schema {
            self.schema.clone()
        }
        pub(super) fn migration_metadata(
            &self,
            namespace: &str,
            schema: &Schema,
            next: u64,
        ) -> Result<Mutation> {
            if self.table != namespace || &self.schema != schema || next == 0 || next > MAX_ID + 1 {
                return Err("migration adapter binding mismatch".into());
            }
            Ok(Mutation::Put(
                META.into(),
                encode(&Meta {
                    source_hash: self.source_hash.clone(),
                    table: self.table.clone(),
                    next,
                })?,
            ))
        }
        pub(super) fn migration_audit(
            &self,
            t: &Indexed<'_>,
            p: &Pin,
            next: u64,
        ) -> Result<(usize, usize)> {
            if self.meta(t, p)?.next != next {
                return Err("migration allocator mismatch".into());
            }
            self.audit(t, p)
        }
        fn meta(&self, t: &Indexed<'_>, p: &Pin) -> Result<Meta> {
            if t.schema(p)? != self.schema {
                return Err("adapter schema mismatch".into());
            }
            let m: Meta = decode(&t.store.get(p, META)?.ok_or("missing adapter metadata")?)?;
            if m.source_hash != self.source_hash
                || m.table != self.table
                || m.next == 0
                || m.next > MAX_ID + 1
            {
                return Err("adapter source or allocator mismatch".into());
            }
            Ok(m)
        }
        fn init(&self, t: &Indexed<'_>, p: &Pin) -> Result<Vec<Mutation>> {
            let mut changes = t.init_plan(p, &self.schema)?;
            changes.push(Mutation::Put(
                META.into(),
                encode(&Meta {
                    source_hash: self.source_hash.clone(),
                    table: self.table.clone(),
                    next: 1,
                })?,
            ));
            Ok(changes)
        }
        fn checked(
            &self,
            actor: &str,
            role: &str,
            op: &str,
            values: Vec<Value>,
        ) -> Result<Vec<Scalar>> {
            if values.len() != self.schema.fields.len() {
                return Err("adapter field count".into());
            }
            let ctx = ServerContext {
                method: "post".into(),
                query: "".into(),
                operation: op.into(),
                actor: actor.into(),
                role: role.into(),
                fields: self
                    .schema
                    .fields
                    .iter()
                    .zip(values)
                    .map(|(f, v)| (f.name.clone(), v))
                    .collect(),
            };
            let r = execute_server_handler_for_table(&self.source, Some(&self.table), &ctx)?;
            if !r.inserts.is_empty()
                || !r.updates.is_empty()
                || !r.deletes.is_empty()
                || !r.query_views.is_empty()
            {
                return Err("unexpected adapter side effect".into());
            }
            if r.fields.len() != self.schema.fields.len() {
                return Err("adapter output schema mismatch".into());
            }
            self.schema
                .fields
                .iter()
                .zip(r.fields)
                .map(|(f, (n, v))| {
                    if f.name != n {
                        return Err("adapter output field mismatch".into());
                    }
                    let s = scalar(v)?;
                    check_scalar(f, &s)?;
                    Ok(s)
                })
                .collect()
        }
        pub(super) fn plan(
            &self,
            t: &Indexed<'_>,
            p: &Pin,
            actor: &str,
            role: &str,
            op: Op,
        ) -> Result<(u64, Vec<Mutation>)> {
            let required = if matches!(&op, Op::Delete(..)) {
                self.roles[2]
            } else {
                self.roles[1]
            };
            if rank(role) < required {
                return Err("adapter write denied".into());
            }
            let mut m = self.meta(t, p)?;
            let (id, change, allocate) = match op {
                Op::Create(values) => {
                    if m.next > MAX_ID {
                        return Err("adapter ID exhausted".into());
                    }
                    let id = m.next;
                    (
                        id,
                        Change::Create(id, self.checked(actor, role, "create", values)?),
                        true,
                    )
                }
                Op::Update(id, rev, values) => {
                    if id >= m.next {
                        return Err("adapter ID not allocated".into());
                    }
                    (
                        id,
                        Change::Update(id, rev, self.checked(actor, role, "update", values)?),
                        false,
                    )
                }
                Op::Delete(id, rev) => {
                    if id >= m.next {
                        return Err("adapter ID not allocated".into());
                    }
                    let r = t.row(p, &self.schema, id)?.ok_or("missing adapter row")?;
                    if r.revision != rev {
                        return Err("stale revision: adapter row".into());
                    }
                    self.checked(
                        actor,
                        role,
                        "delete",
                        r.values.into_iter().map(value).collect(),
                    )?;
                    (id, Change::Delete(id, rev), false)
                }
            };
            let mut changes = t.plan(p, vec![change])?;
            if allocate {
                m.next += 1;
                changes.push(Mutation::Put(META.into(), encode(&m)?));
            }
            Ok((id, changes))
        }
        fn query(
            &self,
            t: &Indexed<'_>,
            p: &Pin,
            role: &str,
            field: &str,
            lo: Option<&Scalar>,
            hi: Option<&Scalar>,
            equal: bool,
            limit: usize,
            cursor: Option<&Cursor>,
        ) -> Result<(Vec<Row>, Option<Cursor>)> {
            if rank(role) < self.roles[0] {
                return Err("adapter read denied".into());
            }
            let m = self.meta(t, p)?;
            let result = t.query(p, field, lo, hi, equal, limit, cursor)?;
            if result.0.iter().any(|r| r.id >= m.next) {
                return Err("unallocated adapter row".into());
            }
            Ok(result)
        }
        fn audit(&self, t: &Indexed<'_>, p: &Pin) -> Result<(usize, usize)> {
            let m = self.meta(t, p)?;
            let raw = encode(&m)?;
            let meta = Some((META, raw.as_str(), m.next));
            match t.audit_bulk(p, meta) {
                Err(e) if e == "bulk audit memory quota" => t.audit_with_meta(p, meta),
                result => result,
            }
        }
        fn commit(
            &self,
            w: &WitnessedPages<BTreeStore>,
            expected: &Pin,
            actor: &str,
            role: &str,
            op: Op,
        ) -> Result<(u64, Pin)> {
            if w.current()? != *expected {
                return Err("stale adapter root".into());
            }
            let (id, changes) =
                self.plan(&Indexed { store: &w.store }, expected, actor, role, op)?;
            Ok((id, w.transact(expected, changes)?))
        }
        fn commit_cached(
            &self,
            session: &mut page_verified_cache::CachedSession<'_>,
            expected: &Pin,
            actor: &str,
            role: &str,
            op: Op,
        ) -> Result<(u64, Pin)> {
            let w = session.witnessed();
            if w.current()? != *expected {
                return Err("stale cached adapter root".into());
            }
            let (id, changes) =
                self.plan(&Indexed { store: &w.store }, expected, actor, role, op)?;
            let pending = session.prepare(expected, changes)?;
            Ok((id, session.resolve(&pending, true)?))
        }
        fn read_current(
            &self,
            w: &WitnessedPages<BTreeStore>,
            role: &str,
            field: &str,
            lo: Option<&Scalar>,
            hi: Option<&Scalar>,
            equal: bool,
            limit: usize,
            cursor: Option<&Cursor>,
        ) -> Result<(Vec<Row>, Option<Cursor>)> {
            if rank(role) < self.roles[0] {
                return Err("adapter read denied".into());
            }
            let p = w.current()?;
            let result = self.query(
                &Indexed { store: &w.store },
                &p,
                role,
                field,
                lo,
                hi,
                equal,
                limit,
                cursor,
            )?;
            w.witness.verify(&WitnessedPages::<BTreeStore>::state(&p))?;
            Ok(result)
        }
    }
    #[cfg(test)]
    const SOURCE: &str = include_str!("../../../examples/inventory-page-adapter.un0");
    #[cfg(test)]
    fn values(name: &str, q: i64, price: i64, locked: bool) -> Vec<Value> {
        vec![
            Value::Text(name.into()),
            Value::Int(q),
            Value::Int(price),
            Value::Int(0),
            Value::Bool(locked),
        ]
    }
    #[cfg(test)]
    pub(super) fn probe(w: &WitnessedPages<BTreeStore>) -> Result<()> {
        let a = Adapter::parse(SOURCE, &["quantity", "amount"])?;
        let t = Indexed { store: &w.store };
        let p = w.current()?;
        // Dedicated empty stream: same fixture as the old index probe is not reused.
        let p = w.transact(&p, a.init(&t, &p)?)?;
        let (id, p) = a.commit(
            w,
            &p,
            "alice",
            "editor",
            Op::Create(values("USB", 3, 500, false)),
        )?;
        assert_eq!(id, 1);
        let (rows, _) = a.read_current(
            w,
            "viewer",
            "amount",
            Some(&Scalar::Int(1500)),
            None,
            true,
            10,
            None,
        )?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);
        assert!(
            a.commit(w, &p, "alice", "editor", Op::Delete(id, 1))
                .is_err()
        );
        let (_, p) = a.commit(w, &p, "alice", "owner", Op::Delete(id, 1))?;
        let (id, p) = a.commit(
            w,
            &p,
            "alice",
            "editor",
            Op::Create(values("LAN", 2, 300, false)),
        )?;
        assert_eq!(id, 2);
        assert_eq!(a.audit(&t, &p)?, (1, 2));
        // Same business rules, allocator and signed CAS through the cached path.
        let mut session = page_verified_cache::CachedSession::open(w)?;
        assert!(
            a.commit_cached(
                &mut session,
                &p,
                "alice",
                "viewer",
                Op::Create(values("denied", 1, 1, false))
            )
            .is_err()
        );
        assert!(
            a.commit_cached(
                &mut session,
                &p,
                "alice",
                "editor",
                Op::Create(values("bad", -1, 1, false))
            )
            .is_err()
        );
        assert_eq!(w.current()?, p);
        let (id, p3) = a.commit_cached(
            &mut session,
            &p,
            "alice",
            "editor",
            Op::Create(values("Cable", 4, 100, false)),
        )?;
        assert_eq!(id, 3);
        assert!(
            a.commit_cached(
                &mut session,
                &p,
                "alice",
                "editor",
                Op::Create(values("stale", 1, 1, false))
            )
            .is_err()
        );
        let (_, p4) = a.commit_cached(
            &mut session,
            &p3,
            "alice",
            "editor",
            Op::Update(id, 1, values("Cable", 5, 100, false)),
        )?;
        assert!(
            a.commit_cached(
                &mut session,
                &p4,
                "alice",
                "editor",
                Op::Update(id, 1, values("stale", 1, 1, false))
            )
            .is_err()
        );
        let (rows, _) = a.read_current(
            w,
            "viewer",
            "amount",
            Some(&Scalar::Int(500)),
            None,
            true,
            10,
            None,
        )?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].id, id);
        assert_eq!(rows[0].revision, 2);
        assert!(
            a.commit_cached(&mut session, &p4, "alice", "editor", Op::Delete(id, 2))
                .is_err()
        );
        let (_, p5) = a.commit_cached(&mut session, &p4, "alice", "owner", Op::Delete(id, 2))?;
        assert_eq!(a.audit(&t, &p5)?, (1, 2));
        assert_eq!(a.meta(&t, &p5)?.next, 4);
        drop(session);
        let session = page_verified_cache::CachedSession::open(w)?;
        assert_eq!(session.witnessed().current()?, p5);
        println!("D0S_UN0_ADAPTER_CACHED_RULE_REVISION_ALLOCATOR_PASS");
        println!("D0S_UN0_ADAPTER_WITNESS_RULE_ALLOCATOR_PASS");
        Ok(())
    }
    #[test]
    fn un0_schema_rules_acl_allocator_and_indexed_pagination() {
        let dir = std::env::temp_dir().join(format!("un0-adapter-{:016x}", rand::random::<u64>()));
        fs::create_dir(&dir).unwrap();
        struct Clean(PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _clean = Clean(dir.clone());
        let store = BTreeStore::open(&dir, [105; 16], &[106; 32]).unwrap();
        let t = Indexed { store: &store };
        let a = Adapter::parse(SOURCE, &["quantity", "amount"]).unwrap();
        let p0 = store.genesis().unwrap();
        let mut p = store.stage(&p0, a.init(&t, &p0).unwrap()).unwrap();
        assert!(
            a.plan(
                &t,
                &p,
                "alice",
                "viewer",
                Op::Create(values("bad", 1, 1, false))
            )
            .is_err()
        );
        assert!(
            a.plan(
                &t,
                &p,
                "alice",
                "editor",
                Op::Create(values("bad", -1, 1, false))
            )
            .is_err()
        );
        assert_eq!(a.meta(&t, &p).unwrap().next, 1);
        for i in 1..=40 {
            let (id, changes) = a
                .plan(
                    &t,
                    &p,
                    "alice",
                    "editor",
                    Op::Create(values("USB", i, 500, i == 1)),
                )
                .unwrap();
            assert_eq!(id, i as u64);
            p = store.stage(&p, changes).unwrap();
        }
        assert_eq!(a.audit(&t, &p).unwrap(), (40, 80));
        let (rows, cur) = a
            .query(
                &t,
                &p,
                "viewer",
                "amount",
                Some(&Scalar::Int(1000)),
                Some(&Scalar::Int(6000)),
                false,
                3,
                None,
            )
            .unwrap();
        assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), vec![2, 3, 4]);
        assert_eq!(rows[0].values[3], Scalar::Int(1000));
        assert!(
            a.query(&t, &p, "unknown", "amount", None, None, false, 10, None)
                .is_err()
        );
        assert!(a.plan(&t, &p, "alice", "owner", Op::Delete(1, 1)).is_err());
        assert!(a.plan(&t, &p, "alice", "editor", Op::Delete(2, 1)).is_err());
        assert!(
            a.plan(
                &t,
                &p,
                "alice",
                "editor",
                Op::Update(2, 2, values("USB", 5, 500, false))
            )
            .is_err()
        );
        let (_, changes) = a
            .plan(
                &t,
                &p,
                "alice",
                "editor",
                Op::Update(2, 1, values("USB", 99, 500, false)),
            )
            .unwrap();
        let p2 = store.stage(&p, changes).unwrap();
        assert!(
            a.query(
                &t,
                &p2,
                "viewer",
                "amount",
                Some(&Scalar::Int(1000)),
                Some(&Scalar::Int(6000)),
                false,
                3,
                cur.as_ref()
            )
            .is_err()
        );
        assert_eq!(
            a.query(
                &t,
                &p2,
                "viewer",
                "amount",
                Some(&Scalar::Int(49500)),
                None,
                true,
                10,
                None
            )
            .unwrap()
            .0[0]
                .id,
            2
        );
        let (_, changes) = a.plan(&t, &p2, "alice", "owner", Op::Delete(2, 2)).unwrap();
        let p3 = store.stage(&p2, changes).unwrap();
        let (id, changes) = a
            .plan(
                &t,
                &p3,
                "alice",
                "editor",
                Op::Create(values("new", 1, 1, false)),
            )
            .unwrap();
        assert_eq!(id, 41);
        let p4 = store.stage(&p3, changes).unwrap();
        assert_eq!(a.audit(&t, &p4).unwrap(), (40, 80));
        assert!(Adapter::parse(SOURCE, &["missing"]).is_err());
        let changed =
            Adapter::parse(&format!("{SOURCE}\n# changed"), &["quantity", "amount"]).unwrap();
        assert!(changed.meta(&t, &p4).is_err());
        let changed = Adapter::parse(SOURCE, &["quantity"]).unwrap();
        assert!(changed.meta(&t, &p4).is_err());
        assert_eq!(a.audit(&t, &p).unwrap(), (40, 80));
        drop(store);
        let store = BTreeStore::open(&dir, [105; 16], &[106; 32]).unwrap();
        let t = Indexed { store: &store };
        assert_eq!(a.meta(&t, &p4).unwrap().next, 42);
        assert_eq!(a.audit(&t, &p4).unwrap(), (40, 80));
        println!("D0S_UN0_ADAPTER_40_ROWS_RULE_ACL_ALLOCATOR_PASS");
    }
}
#[cfg(test)]
pub(crate) fn witness_adapter_probe(root: &Path, id: [u8; 16], binding: Binding) -> Result<()> {
    let w = WitnessedPages::open(BTreeStore::open(root, id, &[66; 32])?, binding)?;
    w.enroll()?;
    un0_adapter::probe(&w)
}

#[path = "page_migration.rs"]
mod page_migration;
#[cfg(test)]
pub(crate) use page_migration::witness_migration_probe;
#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) use page_migration::signed_import_set_probe;
#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) use page_migration::reverse_archive_probe;

#[test]
#[ignore = "bounded opt-in scale trial"]
fn indexed_business_scale_10000() {
    use std::sync::atomic::Ordering::Relaxed;
    let root =
        std::env::temp_dir().join(format!("un0-indexed-scale-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let store = BTreeStore::open(&root, [114; 16], &[115; 32]).unwrap();
    let t = Indexed { store: &store };
    let schema = sample_schema();
    assert_eq!(schema.fields.iter().filter(|f| f.indexed).count(), 3);
    let p0 = store.genesis().unwrap();
    let mut p = store
        .stage(&p0, t.init_plan(&p0, &schema).unwrap())
        .unwrap();
    let start = std::time::Instant::now();
    for batch in 0..625u64 {
        p = t
            .stage(
                &p,
                (batch * 16 + 1..=batch * 16 + 16)
                    .map(|id| {
                        Change::Create(id, sample_values(id as i64, "inventory", id % 2 == 0))
                    })
                    .collect(),
            )
            .unwrap();
        if matches!(batch + 1, 63 | 625) {
            let count = (batch + 1) * 16;
            assert_eq!(store.verify_all(&p).unwrap(), count as usize * 4 + 1);
            println!(
                "D0S_SCALE_PROGRESS business_rows={count} physical_keys={} elapsed_ms={}",
                count * 4 + 1,
                start.elapsed().as_millis()
            );
        }
        // Bound synthetic run time and retain no large fixture.
        assert!(
            start.elapsed().as_secs() < 600,
            "scale trial time budget exceeded"
        );
    }
    assert_eq!(t.audit(&p).unwrap(), (10000, 30000));
    let after = t
        .stage(
            &p,
            vec![Change::Update(
                5000,
                1,
                sample_values(-1, "inventory", true),
            )],
        )
        .unwrap();
    store.objects.objects_read.store(0, Relaxed);
    store.objects.bytes_read.store(0, Relaxed);
    let a = std::time::Instant::now();
    store.shadow_sample(&p, &after, "scale").unwrap();
    let du = a.elapsed().as_micros();
    let dn = store.objects.objects_read.swap(0, Relaxed);
    let db = store.objects.bytes_read.swap(0, Relaxed);
    let a = std::time::Instant::now();
    assert_eq!(store.verify_all(&after).unwrap(), 40001);
    let fu = a.elapsed().as_micros();
    let fnodes = store.objects.objects_read.swap(0, Relaxed);
    let fb = store.objects.bytes_read.swap(0, Relaxed);
    assert_eq!(t.row(&after, &schema, 5000).unwrap().unwrap().revision, 2);
    println!(
        "D0S_BUSINESS_SCALE_10000_PASS delta_us={du} full_us={fu} delta_objects={dn} full_objects={fnodes} delta_bytes={db} full_bytes={fb}"
    );
}

#[test]
fn bulk_initial_indexed_10000_and_exact_audit() {
    let root = std::env::temp_dir().join(format!("un0-bulk-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let s = BTreeStore::open(&root, [116; 16], &[117; 32]).unwrap();
    let t = Indexed { store: &s };
    let schema = sample_schema();
    let mut data = Rows::new();
    data.insert(SCHEMA_KEY.into(), encode(&schema).unwrap());
    for id in 1..=10000u64 {
        let r = Row {
            id,
            revision: 1,
            values: sample_values(id as i64, "inventory", id % 2 == 0),
        };
        check_row(&schema, &r).unwrap();
        data.insert(row_key(id), encode(&r).unwrap());
        data.extend(entries(&schema, &r));
    }
    let p0 = s.genesis().unwrap();
    let started = std::time::Instant::now();
    let p = s.bulk_initial(&p0, data).unwrap();
    let build = started.elapsed().as_millis();
    let started = std::time::Instant::now();
    assert_eq!(t.audit_bulk(&p, None).unwrap(), (10000, 30000));
    let audit = started.elapsed().as_millis();
    assert_eq!(s.verify_all(&p).unwrap(), 40001);
    let after = t
        .stage(
            &p,
            vec![Change::Update(
                5000,
                1,
                sample_values(-1, "inventory", true),
            )],
        )
        .unwrap();
    assert_eq!(t.audit_bulk(&after, None).unwrap(), (10000, 30000));
    let r = t.row(&after, &schema, 5000).unwrap().unwrap();
    let (key, _) = entries(&schema, &r).into_iter().next().unwrap();
    let corrupt = s.stage(&after, vec![Mutation::Delete(key)]).unwrap();
    assert!(t.audit_bulk(&corrupt, None).is_err());
    assert!(s.bulk_initial(&p, vec![("x".into(), "y".into())]).is_err());
    assert!(
        s.bulk_initial(
            &p0,
            vec![("z".into(), "1".into()), ("z".into(), "2".into())]
        )
        .is_err()
    );
    println!("D0S_BULK_10000_EXACT_AUDIT_PASS build_ms={build} audit_ms={audit} keys=40001");
}

#[test]
fn partitioned_audit_exactness_and_skew() {
    let root = std::env::temp_dir().join(format!("un0-partition-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let s = BTreeStore::open(&root, [118; 16], &[119; 32]).unwrap();
    let t = Indexed { store: &s };
    let schema = sample_schema();
    let mut data = Rows::new();
    data.insert(SCHEMA_KEY.into(), encode(&schema).unwrap());
    for id in [1, 2, 33, 4096, u64::MAX - 1] {
        let r = Row {
            id,
            revision: 1,
            values: sample_values(-2, "same", true),
        };
        data.insert(row_key(id), encode(&r).unwrap());
        data.extend(entries(&schema, &r));
    }
    let p = s.bulk_initial(&s.genesis().unwrap(), data).unwrap();
    for parts in [1, 3, 8, 16] {
        assert_eq!(t.audit_partitioned(&p, None, parts).unwrap(), (5, 15));
    }
    assert!(t.audit_partitioned(&p, None, 0).is_err());
    assert!(t.audit_partitioned(&p, None, 65).is_err());
    let r = t.row(&p, &schema, 33).unwrap().unwrap();
    let (key, value) = entries(&schema, &r).into_iter().next().unwrap();
    let missing = s.stage(&p, vec![Mutation::Delete(key.clone())]).unwrap();
    assert!(t.audit_partitioned(&missing, None, 8).is_err());
    let wrong = s
        .stage(&p, vec![Mutation::Put(key.clone(), row_key(2))])
        .unwrap();
    assert!(t.audit_partitioned(&wrong, None, 8).is_err());
    let extra = s
        .stage(&p, vec![Mutation::Put(format!("{key}0"), value)])
        .unwrap();
    assert!(t.audit_partitioned(&extra, None, 8).is_err());
    println!("D0S_PARTITION_AUDIT_EXACT_CORRUPTION_PASS");
}
#[test]
#[ignore = "opt-in bounded 100k synthetic scale trial"]
fn bulk_partitioned_business_scale_100000() {
    use std::sync::atomic::Ordering::Relaxed;
    let root = std::env::temp_dir().join(format!("un0-scale100k-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let s = BTreeStore::open(&root, [120; 16], &[121; 32]).unwrap();
    let t = Indexed { store: &s };
    let schema = sample_schema();
    let start = std::time::Instant::now();
    let mut data = Rows::new();
    data.insert(SCHEMA_KEY.into(), encode(&schema).unwrap());
    for id in 1..=100000u64 {
        let r = Row {
            id,
            revision: 1,
            values: sample_values(id as i64, "inventory", id % 2 == 0),
        };
        check_row(&schema, &r).unwrap();
        data.insert(row_key(id), encode(&r).unwrap());
        data.extend(entries(&schema, &r));
    }
    assert_eq!(data.len(), 400001);
    println!(
        "D0S_SCALE100K_INPUT_READY ms={}",
        start.elapsed().as_millis()
    );
    let start = std::time::Instant::now();
    let p = s.bulk_initial(&s.genesis().unwrap(), data).unwrap();
    let build = start.elapsed().as_millis();
    println!("D0S_SCALE100K_BUILD_PASS rows=100000 keys=400001 ms={build}");
    let start = std::time::Instant::now();
    assert_eq!(t.audit_partitioned(&p, None, 8).unwrap(), (100000, 300000));
    let audit = start.elapsed().as_millis();
    println!("D0S_SCALE100K_AUDIT_PASS rows=100000 indexes=300000 ms={audit}");
    let after = t
        .stage(
            &p,
            vec![Change::Update(
                50000,
                1,
                sample_values(-1, "inventory", true),
            )],
        )
        .unwrap();
    s.objects.objects_read.store(0, Relaxed);
    s.objects.bytes_read.store(0, Relaxed);
    let start = std::time::Instant::now();
    s.shadow_sample(&p, &after, "scale100k").unwrap();
    let du = start.elapsed().as_micros();
    let dn = s.objects.objects_read.swap(0, Relaxed);
    let db = s.objects.bytes_read.swap(0, Relaxed);
    let start = std::time::Instant::now();
    assert_eq!(s.verify_all(&after).unwrap(), 400001);
    let fu = start.elapsed().as_micros();
    let fnodes = s.objects.objects_read.swap(0, Relaxed);
    let fb = s.objects.bytes_read.swap(0, Relaxed);
    assert_eq!(t.row(&after, &schema, 50000).unwrap().unwrap().revision, 2);
    let (objects, bytes) = fs::read_dir(&root)
        .unwrap()
        .fold((0u64, 0u64), |(n, b), e| {
            let e = e.unwrap();
            (n + 1, b + e.metadata().unwrap().len())
        });
    println!(
        "D0S_SCALE100K_PASS build_ms={build} audit_ms={audit} delta_us={du} full_us={fu} delta_objects={dn} full_objects={fnodes} delta_bytes={db} full_bytes={fb} stored_objects={objects} stored_bytes={bytes}"
    );
}

#[cfg(test)]
fn synthetic_sorted(n: u64) -> impl Iterator<Item = Result<(String, String)>> {
    let schema = sample_schema();
    // Index keys sorted by field, token, ID; then record keys, then schema.
    let active = (0..=1u64).flat_map(move |parity| {
        let first = if parity == 0 { 1 } else { 2 };
        (first..=n)
            .step_by(2)
            .map(move |id| Ok((format!("idx/active/{parity}/{id:016x}"), row_key(id))))
    });
    let names = (1..=n).map(|id| {
        Ok((
            format!("idx/name/{}/{id:016x}", hex::encode("inventory")),
            row_key(id),
        ))
    });
    let quantities = (1..=n).map(|id| {
        Ok((
            format!("idx/quantity/{:016x}/{id:016x}", id ^ (1u64 << 63)),
            row_key(id),
        ))
    });
    let rows = (1..=n).map(|id| {
        let r = Row {
            id,
            revision: 1,
            values: sample_values(id as i64, "inventory", id % 2 == 0),
        };
        Ok((row_key(id), encode(&r)?))
    });
    active
        .chain(names)
        .chain(quantities)
        .chain(rows)
        .chain(std::iter::once_with(move || {
            Ok((SCHEMA_KEY.into(), encode(&schema)?))
        }))
}
#[test]
fn streaming_bulk_bounded_frontier_and_exact_indexes() {
    let root = std::env::temp_dir().join(format!("un0-stream-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let s = BTreeStore::open(&root, [122; 16], &[123; 32]).unwrap();
    let t = Indexed { store: &s };
    let p0 = s.genesis().unwrap();
    let start = std::time::Instant::now();
    let p = s.bulk_stream(&p0, synthetic_sorted(10000)).unwrap();
    let build = start.elapsed().as_millis();
    assert_eq!(t.audit_bulk(&p, None).unwrap(), (10000, 30000));
    assert_eq!(s.verify_all(&p).unwrap(), 40001);
    let r = t.row(&p, &sample_schema(), 10000).unwrap().unwrap();
    assert_eq!(r.values, sample_values(10000, "inventory", true));
    assert!(s.bulk_stream(&p, synthetic_sorted(1)).is_err());
    assert!(
        s.bulk_stream(
            &p0,
            [Ok(("z".into(), "1".into())), Ok(("a".into(), "2".into()))]
        )
        .is_err()
    );
    assert!(
        s.bulk_stream(
            &p0,
            [Ok(("a".into(), "1".into())), Err("input failure".into())]
        )
        .is_err()
    );
    // Exact fanout boundary and uneven final levels.
    for n in [1usize, 128, 129, 2048, 2049] {
        let p = s
            .bulk_stream(&p0, (0..n).map(|i| Ok((format!("k/{i:08}"), "v".into()))))
            .unwrap();
        assert_eq!(s.verify_all(&p).unwrap(), n);
    }
    println!("D0S_STREAM_BULK_10000_PASS build_ms={build} keys=40001");
}
#[test]
fn business_capacity_budget_is_physical_not_logical() {
    // Three indexes plus schema and adapter metadata.
    let required = 1_000_000usize
        .checked_mul(4)
        .unwrap()
        .checked_add(2)
        .unwrap();
    assert_eq!(required, 4_000_002);
    assert!(required > MAX_ROWS);
    let mut level = required.div_ceil(LEAF_ROWS);
    let mut nodes = level;
    while level > 1 {
        level = level.div_ceil(FANOUT);
        nodes += level;
    }
    assert!(nodes < MAX_NODES);
    // Worst case 1 large entry/leaf would exceed the independent node ceiling.
    assert!(required > MAX_NODES);
    println!(
        "D0S_CAPACITY_PLAN physical_keys={required} packed_nodes={nodes} current_key_cap={MAX_ROWS} node_cap={MAX_NODES}"
    );
}

#[cfg(test)]
const SCALE_META: &str = "meta/scale/v1";
#[cfg(test)]
fn synthetic_scale_row(id: u64) -> Row {
    Row {
        id,
        revision: 1,
        values: sample_values(id as i64, "inventory", id % 2 == 0),
    }
}
#[cfg(test)]
fn synthetic_scale_stream(n: u64) -> impl Iterator<Item = Result<(String, String)>> {
    // Add one allocator-like metadata key in its sorted position. This fixture
    // is not the UN0 adapter metadata format.
    let mut it = synthetic_sorted(n);
    let mut next = it.next();
    let mut emitted = false;
    std::iter::from_fn(move || {
        if !emitted
            && next
                .as_ref()
                .is_some_and(|item| item.as_ref().is_ok_and(|(k, _)| k.as_str() > SCALE_META))
        {
            emitted = true;
            return Some(Ok((SCALE_META.into(), (n + 1).to_string())));
        }
        let out = next.take();
        next = it.next();
        out
    })
}
// Exact, constant-size oracle for this deterministic fixture only. The expected
// entries are derived independently from typed rows, not the sorted generator.
#[cfg(test)]
fn audit_synthetic_scale(s: &BTreeStore, p: &Pin, n: u64) -> Result<(usize, usize)> {
    let schema = sample_schema();
    let schema_value = encode(&schema)?;
    let meta_value = (n + 1).to_string();
    let mut rows = 0usize;
    let mut indexes = 0usize;
    let mut schema_seen = false;
    let mut meta_seen = false;
    let count = s.scan_each(p, |k, v| {
        if k == SCHEMA_KEY {
            if schema_seen || v != schema_value {
                return Err("scale schema mismatch".into());
            }
            schema_seen = true;
        } else if k == SCALE_META {
            if meta_seen || v != meta_value {
                return Err("scale metadata mismatch".into());
            }
            meta_seen = true;
        } else if let Some(id) = k.strip_prefix("row/") {
            let id = u64::from_str_radix(id, 16).map_err(|_| "scale row id")?;
            if id == 0 || id > n || k != row_key(id) || v != encode(&synthetic_scale_row(id))? {
                return Err("scale row mismatch".into());
            }
            rows += 1;
        } else if k.starts_with("idx/") {
            let id = u64::from_str_radix(v.strip_prefix("row/").ok_or("scale index ref")?, 16)
                .map_err(|_| "scale index id")?;
            if id == 0
                || id > n
                || v != row_key(id)
                || entries(&schema, &synthetic_scale_row(id))
                    .get(k)
                    .map(String::as_str)
                    != Some(v)
            {
                return Err("scale index mismatch".into());
            }
            indexes += 1;
        } else {
            return Err("scale unknown key".into());
        }
        Ok(())
    })?;
    if !schema_seen
        || !meta_seen
        || rows != n as usize
        || indexes != 3 * n as usize
        || count != 4 * n as usize + 2
    {
        return Err("scale cardinality mismatch".into());
    }
    Ok((rows, indexes))
}
#[test]
fn scale_profile_and_single_pass_oracle() {
    let root =
        std::env::temp_dir().join(format!("un0-scale-profile-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let mut limited = BTreeStore::open(&root, [124; 16], &[125; 32]).unwrap();
    assert_eq!(limited.max_rows, MAX_ROWS);
    limited.max_rows = 128;
    let p0 = limited.genesis().unwrap();
    let scale = BTreeStore::open_scale(&root, [124; 16], &[125; 32]).unwrap();
    assert_eq!(scale.max_rows, SCALE_ROWS);
    assert!(
        limited
            .bulk_stream(&p0, synthetic_scale_stream(33))
            .is_err()
    );
    let p = scale.bulk_stream(&p0, synthetic_scale_stream(33)).unwrap();
    assert!(limited.verify_all(&p).is_err());
    assert_eq!(audit_synthetic_scale(&scale, &p, 33).unwrap(), (33, 99));
    let bad = scale
        .stage(&p, vec![Mutation::Delete(row_key(33))])
        .unwrap();
    assert!(audit_synthetic_scale(&scale, &bad, 33).is_err());
    let bad = scale
        .stage(
            &p,
            vec![Mutation::Put(
                row_key(33),
                encode(&synthetic_scale_row(32)).unwrap(),
            )],
        )
        .unwrap();
    assert!(audit_synthetic_scale(&scale, &bad, 33).is_err());
    let r = synthetic_scale_row(33);
    let (k, _) = entries(&sample_schema(), &r).into_iter().next().unwrap();
    let bad = scale
        .stage(&p, vec![Mutation::Put(k, row_key(32))])
        .unwrap();
    assert!(audit_synthetic_scale(&scale, &bad, 33).is_err());
    println!("D0S_SCALE_PROFILE_AND_ORACLE_PASS");
}
#[test]
#[ignore = "opt-in 1M synthetic records; isolated test-only capacity"]
fn streaming_business_scale_1000000() {
    use std::sync::atomic::Ordering::Relaxed;
    let root = std::env::temp_dir().join(format!("un0-scale1m-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let s = BTreeStore::open_scale(&root, [126; 16], &[127; 32]).unwrap();
    let start = std::time::Instant::now();
    let mut emitted = 0usize;
    let p = s
        .bulk_stream(
            &s.genesis().unwrap(),
            synthetic_scale_stream(1_000_000).map(|item| {
                emitted += 1;
                if emitted % 400000 == 0 {
                    println!(
                        "D0S_SCALE1M_INPUT_PROGRESS keys={emitted} ms={}",
                        start.elapsed().as_millis()
                    );
                }
                if start.elapsed().as_secs() > 1200 {
                    return Err("scale construction time budget".into());
                }
                item
            }),
        )
        .unwrap();
    let build = start.elapsed().as_millis();
    println!("D0S_SCALE1M_BUILD_PASS rows=1000000 keys=4000002 ms={build}");
    let default = BTreeStore::open(&root, [126; 16], &[127; 32]).unwrap();
    assert!(default.verify_all(&p).is_err());
    let start = std::time::Instant::now();
    assert_eq!(
        audit_synthetic_scale(&s, &p, 1_000_000).unwrap(),
        (1_000_000, 3_000_000)
    );
    let audit = start.elapsed().as_millis();
    println!("D0S_SCALE1M_ORACLE_PASS ms={audit}");
    let t = Indexed { store: &s };
    let after = t
        .stage(
            &p,
            vec![Change::Update(
                500000,
                1,
                sample_values(-1, "inventory", true),
            )],
        )
        .unwrap();
    s.objects.objects_read.store(0, Relaxed);
    s.objects.bytes_read.store(0, Relaxed);
    let start = std::time::Instant::now();
    s.shadow_sample(&p, &after, "scale1m").unwrap();
    let du = start.elapsed().as_micros();
    let dn = s.objects.objects_read.swap(0, Relaxed);
    let db = s.objects.bytes_read.swap(0, Relaxed);
    let start = std::time::Instant::now();
    assert_eq!(s.verify_all(&after).unwrap(), 4_000_002);
    let fu = start.elapsed().as_micros();
    let fnodes = s.objects.objects_read.swap(0, Relaxed);
    let fb = s.objects.bytes_read.swap(0, Relaxed);
    assert_eq!(
        t.row(&after, &sample_schema(), 500000)
            .unwrap()
            .unwrap()
            .revision,
        2
    );
    let (objects, bytes) = fs::read_dir(&root)
        .unwrap()
        .fold((0u64, 0u64), |(n, b), e| {
            let e = e.unwrap();
            (n + 1, b + e.metadata().unwrap().len())
        });
    println!(
        "D0S_SCALE1M_PASS build_ms={build} oracle_ms={audit} delta_us={du} full_us={fu} delta_objects={dn} full_objects={fnodes} delta_bytes={db} full_bytes={fb} stored_objects={objects} stored_bytes={bytes}"
    );
}

#[test]
fn cached_indexed_10000_repeated_updates() {
    use std::sync::atomic::Ordering::Relaxed;
    let root =
        std::env::temp_dir().join(format!("un0-cache-indexed-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let s = BTreeStore::open(&root, [130; 16], &[131; 32]).unwrap();
    let t = Indexed { store: &s };
    let mut p = s
        .bulk_stream(&s.genesis().unwrap(), synthetic_sorted(10000))
        .unwrap();
    let start = std::time::Instant::now();
    let mut cache = page_verified_cache::VerifiedCache::build(&s, &p).unwrap();
    let build = start.elapsed().as_micros();
    let mut cached = vec![];
    let mut full = vec![];
    for i in 0..5u64 {
        let id = 1000 + i * 1500;
        let after = t
            .stage(
                &p,
                vec![Change::Update(
                    id,
                    1,
                    sample_values(-(id as i64), "inventory", true),
                )],
            )
            .unwrap();
        s.objects.objects_read.store(0, Relaxed);
        let start = std::time::Instant::now();
        let (next, count, hits) = cache.advance(&p, &after).unwrap();
        let cu = start.elapsed().as_micros();
        let cr = s.objects.objects_read.swap(0, Relaxed);
        let start = std::time::Instant::now();
        assert_eq!(s.verify_all(&after).unwrap(), 40001);
        let fu = start.elapsed().as_micros();
        let fr = s.objects.objects_read.swap(0, Relaxed);
        assert_eq!(count, 40001);
        assert!(cr >= fr && hits > 0);
        cached.push(cu);
        full.push(fu);
        cache = next;
        p = after;
        println!(
            "D0S_CACHE_INDEXED_SAMPLE i={i} cached_us={cu} full_us={fu} hits={hits} cached_reads={cr} full_reads={fr}"
        );
    }
    assert_eq!(t.audit_bulk(&p, None).unwrap(), (10000, 30000));
    cached.sort();
    full.sort();
    println!(
        "D0S_CACHE_INDEXED_10000_PASS build_us={build} cached_median_us={} full_median_us={} samples=5",
        cached[2], full[2]
    );
}

#[path = "page_schema_evolution.rs"]
mod page_schema_evolution;

#[cfg(test)]
pub(crate) use page_schema_evolution::witness_evolution_probe;

#[cfg(feature = "d0s-v4-lab")]
pub(crate) fn runtime_check(config: &Path) -> Result<()> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        directory: PathBuf,
        store: String,
        key_file: PathBuf,
        source: PathBuf,
        indexes: Vec<String>,
        witness: Binding,
    }
    if !config.is_absolute() {
        return Err("absolute lab config required".into());
    }
    let meta = fs::symlink_metadata(config).map_err(|_| "lab config missing")?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 32768 {
        return Err("invalid lab config".into());
    }
    let c: Config = serde_json::from_slice(&fs::read(config).map_err(|_| "lab config read")?)
        .map_err(|_| "lab config decode")?;
    if !c.key_file.is_absolute() || !c.source.is_absolute() {
        return Err("absolute lab paths required".into());
    }
    let meta = fs::symlink_metadata(&c.source).map_err(|_| "lab source missing")?;
    if !meta.is_file() || meta.file_type().is_symlink() || meta.len() > 65536 {
        return Err("lab source invalid".into());
    }
    let id: [u8; 16] = hex::decode(&c.store)
        .map_err(|_| "lab store id")?
        .try_into()
        .map_err(|_| "lab store id length")?;
    if hex::encode(id) != c.store {
        return Err("lab store id canonical".into());
    }
    let key = Zeroizing::new(crate::registry::read_key(&c.key_file)?);
    let source = fs::read_to_string(&c.source).map_err(|_| "lab source read")?;
    let indexes: Vec<_> = c.indexes.iter().map(String::as_str).collect();
    let a = un0_adapter::Adapter::parse(&source, &indexes)?;
    let w = WitnessedPages::open(BTreeStore::open(&c.directory, id, &*key)?, c.witness)?;
    let p = w.current()?;
    let t = Indexed { store: &w.store };
    let (_, next) = a.evolution_binding(&t, &p)?;
    let (rows, indexes) = a.migration_audit(&t, &p, next)?;
    w.witness.verify(&WitnessedPages::<BTreeStore>::state(&p))?;
    println!(
        "D0S_V4_LAB_CHECK_OK rows={rows} indexes={indexes} next={next} generation={}",
        p.generation
    );
    Ok(())
}

#[cfg(feature = "d0s-v4-lab")]
pub(crate) use page_schema_evolution::RuntimeBackend;

#[cfg(feature = "d0s-v4-lab")]
#[test]
fn runtime_rows_over_32_paginated_and_searchable() {
    let root =
        std::env::temp_dir().join(format!("un0-runtime-pages-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let store = BTreeStore::open(&root, [161; 16], &[162; 32]).unwrap();
    let a = un0_adapter::Adapter::parse(
        include_str!("../../../examples/inventory-page-adapter.un0"),
        &["quantity", "amount"],
    )
    .unwrap();
    let schema = a.evolution_schema();
    let mut physical = Rows::new();
    physical.insert(SCHEMA_KEY.into(), encode(&schema).unwrap());
    let Mutation::Put(k, v) = a.migration_metadata("inventory", &schema, 5150).unwrap() else {
        panic!("metadata")
    };
    physical.insert(k, v);
    for id in 5000..5150u64 {
        let r = Row {
            id,
            revision: 1,
            values: vec![
                Scalar::Text(if id % 2 == 0 { "Even" } else { "Odd" }.into()),
                Scalar::Int(2),
                Scalar::Int(300),
                Scalar::Int(600),
                Scalar::Bool(false),
            ],
        };
        physical.insert(row_key(id), encode(&r).unwrap());
        physical.extend(entries(&schema, &r));
    }
    let p = store
        .bulk_initial(&store.genesis().unwrap(), physical)
        .unwrap();
    let t = Indexed { store: &store };
    assert_eq!(a.migration_audit(&t, &p, 5150).unwrap(), (150, 300));
    let (first, next) = a.runtime_rows(&t, &p, "viewer", 0, "").unwrap();
    assert_eq!(first.len(), 100);
    assert_eq!(next, Some(5099));
    let (last, next) = a.runtime_rows(&t, &p, "viewer", 5099, "").unwrap();
    assert_eq!(last.len(), 50);
    assert_eq!(next, None);
    assert_eq!(last[0].id, 5100);
    let (matches, next) = a.runtime_rows(&t, &p, "viewer", 0, "even").unwrap();
    assert_eq!(matches.len(), 75);
    assert_eq!(next, None);
    assert!(a.runtime_rows(&t, &p, "invalid", 0, "").is_err());
    println!("D0S_RUNTIME_150_ROWS_ID_5000_PAGINATION_PASS");
}

#[test]
fn composite_index_atomic_prefix_range_and_legacy_encoding() {
    let root = std::env::temp_dir().join(format!("un0-composite-{:016x}", rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = Cleanup(root.clone());
    let s = BTreeStore::open(&root, [132; 16], &[133; 32]).unwrap();
    let t = Indexed { store: &s };
    let mut schema = sample_schema();
    let old = encode(&schema).unwrap();
    assert!(!old.contains("composite"));
    assert_eq!(decode::<Schema>(&old).unwrap(), schema);
    schema.fields[1].indexed = false;
    schema.fields[2].indexed = false;
    schema.composite.push(Composite {
        name: "name_quantity".into(),
        fields: vec!["name".into(), "quantity".into()],
    });
    schema.composite.push(Composite {
        name: "active_name".into(),
        fields: vec!["active".into(), "name".into()],
    });
    let p0 = s.genesis().unwrap();
    let p = s.stage(&p0, t.init_plan(&p0, &schema).unwrap()).unwrap();
    let p = t
        .stage(
            &p,
            vec![
                Change::Create(1, sample_values(-2, "A", true)),
                Change::Create(2, sample_values(0, "A", false)),
                Change::Create(3, sample_values(2, "A", true)),
                Change::Create(4, sample_values(1, "AB", true)),
                Change::Create(5, sample_values(2, "A", true)),
            ],
        )
        .unwrap();
    assert_eq!(t.audit(&p).unwrap(), (5, 15));
    assert_eq!(t.audit_bulk(&p, None).unwrap(), (5, 15));
    assert_eq!(t.audit_partitioned(&p, None, 3).unwrap(), (5, 15));
    let eq = [Scalar::Text("A".into())];
    let (rows, cur) = t
        .query_composite(
            &p,
            "name_quantity",
            &eq,
            Some(&Scalar::Int(0)),
            None,
            2,
            None,
        )
        .unwrap();
    assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), vec![2, 3]);
    let (rows, _) = t
        .query_composite(
            &p,
            "name_quantity",
            &eq,
            Some(&Scalar::Int(0)),
            None,
            2,
            cur.as_ref(),
        )
        .unwrap();
    assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), vec![5]);
    assert!(
        t.query_composite(&p, "name_quantity", &eq, None, None, 2, cur.as_ref())
            .is_err()
    );
    let (rows, _) = t
        .query_composite(
            &p,
            "name_quantity",
            &[Scalar::Text("A".into()), Scalar::Int(2)],
            None,
            None,
            10,
            None,
        )
        .unwrap();
    assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), vec![3, 5]);
    assert!(
        t.query_composite(&p, "name_quantity", &[Scalar::Int(1)], None, None, 10, None)
            .is_err()
    );
    let after = t
        .stage(
            &p,
            vec![
                Change::Update(3, 1, sample_values(7, "B", true)),
                Change::Delete(5, 1),
            ],
        )
        .unwrap();
    assert_eq!(t.audit_partitioned(&after, None, 3).unwrap(), (4, 12));
    assert!(
        t.query_composite(
            &after,
            "name_quantity",
            &eq,
            Some(&Scalar::Int(0)),
            None,
            2,
            cur.as_ref()
        )
        .is_err()
    );
    let (rows, _) = t
        .query_composite(&after, "name_quantity", &eq, None, None, 10, None)
        .unwrap();
    assert_eq!(rows.iter().map(|r| r.id).collect::<Vec<_>>(), vec![1, 2]);
    let r = t.row(&after, &schema, 3).unwrap().unwrap();
    let key = composite_key(&schema, &schema.composite[0], &r).unwrap();
    let bad = s.stage(&after, vec![Mutation::Delete(key)]).unwrap();
    assert!(t.audit_bulk(&bad, None).is_err());
    let mut invalid = schema.clone();
    invalid.composite[0].fields = vec!["name".into(), "name".into()];
    assert!(check_schema(&invalid).is_err());
    assert!(
        t.stage(
            &after,
            vec![Change::Create(9, sample_values(1, &"x".repeat(97), true))]
        )
        .is_err()
    );
    let a = un0_adapter::Adapter::parse(
        include_str!("../../../examples/inventory-page-adapter.un0"),
        &["quantity", "by_name=name+amount"],
    )
    .unwrap();
    assert_eq!(index_count(&a.evolution_schema()), 2);
    println!("D0S_COMPOSITE_ATOMIC_PREFIX_RANGE_LEGACY_PASS");
}

#[test]
fn declared_composite_and_multi_table_independent_storage(){
    let raw=r#"
table inventory = recordset("name:text","quantity:int") {
  page "Inventory"
  route "/inventory"
  permit "read" "viewer"
  permit "write" "editor"
  permit "delete" "owner"
  index by_name_quantity(name, quantity)
  on post { require field_quantity >= 0 "Quantity" }
}
table customers = recordset("name:text","active:bool") {
  page "Customers"
  route "/customers"
  permit "read" "owner"
  permit "write" "owner"
  permit "delete" "owner"
  index by_active_name(active, name)
}
"#;
    use un0_adapter::{Adapter,Op};
    use un0_core::Value;
    assert!(Adapter::parse(raw,&[]).is_err());
    let a=Adapter::parse_selected(raw,&[],Some("inventory")).unwrap();
    let b=Adapter::parse_selected(raw,&[],Some("customers")).unwrap();
    assert_eq!(a.table_name(),"inventory");
    assert_eq!(b.table_name(),"customers");
    assert!(Adapter::parse_selected(raw,&["quantity"],Some("inventory")).is_err());
    assert!(Adapter::parse_selected(&raw.replace("/customers","/inventory"),&[],Some("inventory")).is_err());
    assert!(Adapter::parse_selected(&raw.replace("by_name_quantity(name, quantity)","by_name_quantity(name, unknown)"),&[],Some("inventory")).is_err());
    assert!(un0_core::parse(&raw.replace("by_name_quantity(name, quantity)","by_name_quantity(name, name)")).is_err());
    let root=std::env::temp_dir().join(format!("un0-multitable-{:016x}",rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    let _cleanup=Cleanup(root.clone());
    let ap=root.join("inventory");let bp=root.join("customers");
    fs::create_dir(&ap).unwrap();fs::create_dir(&bp).unwrap();
    let sa=BTreeStore::open(&ap,[163;16],&[164;32]).unwrap();
    let sb=BTreeStore::open(&bp,[165;16],&[166;32]).unwrap();
    let ta=Indexed{store:&sa};let tb=Indexed{store:&sb};
    let init=|t:&Indexed<'_>,a:&Adapter|->Pin{
        let p=t.store.genesis().unwrap();
        let schema=a.evolution_schema();
        let mut m=t.init_plan(&p,&schema).unwrap();
        m.push(a.migration_metadata(a.table_name(),&schema,1).unwrap());
        t.store.stage(&p,m).unwrap()
    };
    let pa=init(&ta,&a);let pb=init(&tb,&b);
    let (id,ops)=a.plan(&ta,&pa,"alice","editor",Op::Create(vec![Value::Text("Cable".into()),Value::Int(5)])).unwrap();
    assert_eq!(id,1);
    let pa=sa.stage(&pa,ops).unwrap();
    let (id,ops)=b.plan(&tb,&pb,"alice","owner",Op::Create(vec![Value::Text("Customer".into()),Value::Bool(true)])).unwrap();
    assert_eq!(id,1);
    let pb=sb.stage(&pb,ops).unwrap();
    assert_eq!(a.migration_audit(&ta,&pa,2).unwrap(),(1,1));
    assert_eq!(b.migration_audit(&tb,&pb,2).unwrap(),(1,1));
    assert!(a.evolution_binding(&tb,&pb).is_err());
    assert!(b.evolution_binding(&ta,&pa).is_err());
    let (r,_)=a.named_index_query(&ta,&pa,"viewer","by_name_quantity",&[Scalar::Text("Cable".into())],Some(&Scalar::Int(1)),None,10,None).unwrap();
    assert_eq!(r[0].values[1],Scalar::Int(5));
    assert!(b.named_index_query(&tb,&pb,"viewer","by_active_name",&[Scalar::Bool(true)],None,None,10,None).is_err());
    let (r,_)=b.named_index_query(&tb,&pb,"owner","by_active_name",&[Scalar::Bool(true)],None,None,10,None).unwrap();
    assert_eq!(r[0].values[0],Scalar::Text("Customer".into()));

    let select=|text:&str|{
        let program=un0_core::parse(text).unwrap();
        match program.into_iter().next().unwrap(){un0_core::Statement::Select(_,query)=>query,_=>panic!("SELECT expected")}
    };
    let query=select("let result = select inventory where name == \"Cable\" and quantity >= 1 and quantity < 10");
    let (r,_)=a.select_indexed(&ta,&pa,"viewer",&query,10,None).unwrap();
    assert_eq!(r.len(),1);
    assert_eq!(r[0].id,1);
    let wrong=select("let result = select customers where active == true");
    assert!(a.select_indexed(&ta,&pa,"viewer",&wrong,10,None).is_err());
    let unsupported=select("let result = select inventory where name == \"Cable\" or quantity >= 1");
    assert!(a.select_indexed(&ta,&pa,"viewer",&unsupported,10,None).is_err());
    println!("D0S_UN0_SELECT_COMPOSITE_PUSHDOWN_PASS");

    let declared=raw.replace("  on post { require field_quantity >= 0 \"Quantity\" }","  on get { let result = select inventory where name == \"Cable\" and quantity >= 1 and quantity < 10 rows result }\n  on post { require field_quantity >= 0 \"Quantity\" }");
    let va=Adapter::parse_selected(&declared,&[],Some("inventory")).unwrap();
    let vp=root.join("get");fs::create_dir(&vp).unwrap();
    let vs=BTreeStore::open(&vp,[167;16],&[168;32]).unwrap();
    let vt=Indexed{store:&vs};
    let v0=init(&vt,&va);
    let (_,m)=va.plan(&vt,&v0,"alice","editor",Op::Create(vec![Value::Text("Cable".into()),Value::Int(5)])).unwrap();
    let v1=vs.stage(&v0,m).unwrap();
    let (_,m)=va.plan(&vt,&v1,"alice","editor",Op::Create(vec![Value::Text("Other".into()),Value::Int(5)])).unwrap();
    let v2=vs.stage(&v1,m).unwrap();
    #[cfg(feature="d0s-v4-lab")]
    {
        let (name,result)=va.runtime_view(&vt,&v2,"viewer").unwrap().unwrap();
        assert_eq!(name,"result");assert_eq!(result.rows.len(),1);assert_eq!(result.rows[0].id,1);
        assert!(va.runtime_view(&vt,&v2,"unknown").is_err());
    }
    assert!(Adapter::parse_selected(&declared.replace("quantity >= 1","quantity != 1"),&[],Some("inventory")).is_err());
    assert!(Adapter::parse_selected(&declared.replace("rows result","respond \"bad\""),&[],Some("inventory")).is_err());

    let join_source=raw.replace("  index by_active_name(active, name)","  index by_active_name(active, name)\n  on get { let linked = select customers join inventory on customers.name = inventory.name where right_quantity >= 1 rows linked }");
    assert!(Adapter::parse_selected(&join_source,&[],Some("customers")).is_ok());
    let denied=join_source.replace("permit \"read\" \"viewer\"","permit \"read\" \"owner\"").replace("permit \"read\" \"owner\"\n  permit \"write\" \"owner\"","permit \"read\" \"viewer\"\n  permit \"write\" \"owner\"");
    assert!(Adapter::parse_selected(&denied,&[],Some("customers")).is_err());
    assert!(Adapter::parse_selected(&join_source.replace("inventory.name where","inventory.quantity where"),&[],Some("customers")).is_err());
    println!("D0S_NATIVE_JOIN_DECLARATION_ACL_TYPES_PASS");
    println!("D0S_DECLARED_GET_INDEX_VIEW_PASS");
    println!("D0S_DECLARED_COMPOSITE_MULTI_TABLE_ISOLATION_PASS");
}

#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) use page_schema_evolution::multi_runtime_probe;

#[cfg(feature="d0s-v4-lab")]
#[test]
fn index_join_right_table_over_4096(){
    use un0_core::{Value,GenericRecord,RecordSet,FieldDef,FieldKind};
    let root=std::env::temp_dir().join(format!("un0-index-join-{:016x}",rand::random::<u64>()));
    fs::create_dir(&root).unwrap();
    struct Cleanup(PathBuf);
    impl Drop for Cleanup{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
    let _cleanup=Cleanup(root.clone());
    let raw=r#"table inventory = recordset("name:text","quantity:int") {
      page "Inventory"
      route "/inventory"
      permit "read" "viewer"
      permit "write" "editor"
      permit "delete" "owner"
      index by_name_quantity(name, quantity)
    }"#;
    let a=un0_adapter::Adapter::parse(raw,&[]).unwrap();
    let schema=a.evolution_schema();
    let store=BTreeStore::open(&root,[186;16],&[187;32]).unwrap();
    let mut physical=Rows::new();
    physical.insert(SCHEMA_KEY.into(),encode(&schema).unwrap());
    let Mutation::Put(k,v)=a.migration_metadata("inventory",&schema,5001).unwrap() else{panic!("meta")};
    physical.insert(k,v);
    for id in 1..=5000{
        let r=Row{id,revision:1,values:vec![Scalar::Text(if id==100||id==5000{"Cable".into()}else{format!("Item{id:04}")}),Scalar::Int(id as i64)]};
        physical.insert(row_key(id),encode(&r).unwrap());
        physical.extend(entries(&schema,&r));
    }
    let p=store.bulk_initial(&store.genesis().unwrap(),physical).unwrap();
    let t=Indexed{store:&store};
    assert_eq!(a.migration_audit(&t,&p,5001).unwrap(),(5000,5000));
    assert!(a.runtime_snapshot(&t,&p,"viewer").is_err());
    let left=RecordSet{fields:vec![FieldDef{name:"name".into(),kind:FieldKind::Text}],rows:vec![GenericRecord{id:1,values:vec![Value::Text("Cable".into())]},GenericRecord{id:2,values:vec![Value::Text("missing".into())]}],next_id:0};
    let ast=un0_core::parse("let found = select customers join inventory on customers.name = inventory.name order by right_quantity asc").unwrap();
    let un0_core::Statement::Select(_,query)=&ast[0] else{panic!("select")};
    let start=std::time::Instant::now();
    let out=query.execute_native_index_join(&left,&a.runtime_field_defs(),|v|a.runtime_join_lookup(&t,&p,"viewer","name",v)).unwrap();
    assert_eq!(out.rows.iter().map(|r|r.values[2].clone()).collect::<Vec<_>>(),vec![Value::Int(100),Value::Int(5000)]);
    assert!(a.runtime_join_lookup(&t,&p,"invalid","name",&Value::Text("Cable".into())).is_err());
    assert!(a.runtime_join_lookup(&t,&p,"viewer","quantity",&Value::Int(100)).is_err());
    println!("D0S_INDEX_JOIN_RIGHT_5000_PASS lookup_us={}",start.elapsed().as_micros());
}

#[cfg(any(test,feature="d0s-v4-lab"))]
#[path = "page_tenant_tx.rs"]
mod page_tenant_tx;
#[cfg(test)]
pub(crate) use page_tenant_tx::tenant_tx_probe;

#[cfg(feature="d0s-v4-lab")]
pub(crate) use page_tenant_tx::TenantRuntime;
