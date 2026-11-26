//! Test-only ordered copy-on-write index. Independent V3 store.
use super::*;
const MAGIC: &[u8; 8] = b"D0SORD03";
const FORMAT: &str = "D0S_ORDERED_MANIFEST_V3";
const HEAD: usize = 77; // magic, store, generation, depth, interval hash, nonce
const DEPTH: u8 = 24;
const MAX_NODES: usize = 131071;
const MAX_ROWS: usize = 1_000_000;
const PAGE_ROWS: usize = 128;
const RANGE_LIMIT: usize = 100;
const RANGE_NODES: usize = 4096;
// Bounded root rebuild on excessive path depth; not a general B-tree.
const REBALANCE_DEPTH: u8 = 12;
const REBUILD_ROWS: usize = 16384;
const REBUILD_BYTES: usize = 16 * 1024 * 1024;
const REBUILD_NODES: usize = 4096;

#[derive(Clone, Default, Serialize)]
struct Bounds {
    lower: Option<String>,
    upper: Option<String>,
}
impl Bounds {
    fn contains(&self, k: &str) -> bool {
        self.lower.as_deref().is_none_or(|v| k >= v) && self.upper.as_deref().is_none_or(|v| k < v)
    }
    fn split(&self, k: &str) -> Result<(Self, Self)> {
        if !valid_key(k) || !self.contains(k) || self.lower.as_deref() == Some(k) {
            return Err("invalid ordered separator".into());
        }
        Ok((
            Self {
                lower: self.lower.clone(),
                upper: Some(k.into()),
            },
            Self {
                lower: Some(k.into()),
                upper: self.upper.clone(),
            },
        ))
    }
    fn overlaps(&self, lo: Option<&str>, hi: Option<&str>, after: Option<&str>) -> bool {
        !self
            .upper
            .as_deref()
            .is_some_and(|u| lo.is_some_and(|l| u <= l) || after.is_some_and(|a| u <= a))
            && !self
                .lower
                .as_deref()
                .is_some_and(|l| hi.is_some_and(|h| l >= h))
    }
    fn digest(&self) -> Result<[u8; 32]> {
        Ok(Sha256::digest(serde_json::to_vec(self).map_err(|_| "interval encode")?).into())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OrderedManifest {
    format: String,
    store: String,
    generation: u64,
    previous: Option<String>,
    root: Option<PageRef>,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum Node {
    Leaf {
        rows: Rows,
    },
    Branch {
        separator: String,
        left: Option<PageRef>,
        right: Option<PageRef>,
    },
}
fn valid_ref(r: &Option<PageRef>, g: u64) -> bool {
    r.as_ref()
        .is_none_or(|r| r.generation > 0 && r.generation <= g && valid_hash(&r.digest))
}
fn key(c: &Mutation) -> &str {
    match c {
        Mutation::Put(k, _) | Mutation::Delete(k) => k,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Cursor {
    pin: Pin,
    lower: Option<String>,
    upper: Option<String>,
    after: String,
}
pub(super) struct RangePage {
    pub(super) rows: Vec<(String, String)>,
    next: Option<Cursor>,
}
struct RangeRead<'a> {
    lo: Option<&'a str>,
    hi: Option<&'a str>,
    after: Option<&'a str>,
    limit: usize,
    rows: Vec<(String, String)>,
    nodes: usize,
}
pub(super) struct OrderedStore {
    objects: PageStore,
    key: Zeroizing<[u8; 32]>,
}
impl OrderedStore {
    pub(super) fn open(root: &Path, id: [u8; 16], master: &[u8; 32]) -> Result<Self> {
        let objects = PageStore::open(root, id, master)?;
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&id), master)
            .expand(b"D0S/pages/ordered/v3/aes256gcm", &mut *key)
            .map_err(|_| "ordered key")?;
        Ok(Self { objects, key })
    }
    fn manifest(&self, p: &Pin) -> Result<OrderedManifest> {
        let b = self.objects.read_object(&p.digest, MANIFEST_LIMIT)?;
        let m: OrderedManifest =
            serde_json::from_slice(&b).map_err(|_| "ordered manifest decode")?;
        if serde_json::to_vec(&m).map_err(|_| "ordered manifest encode")? != b
            || m.format != FORMAT
            || m.store != hex::encode(self.objects.store)
            || m.generation != p.generation
            || (m.generation == 0 && (m.previous.is_some() || m.root.is_some()))
            || (m.generation > 0 && !m.previous.as_deref().is_some_and(valid_hash))
            || !valid_ref(&m.root, m.generation)
        {
            return Err("invalid ordered manifest".into());
        }
        Ok(m)
    }
    fn stage_manifest(&self, m: &OrderedManifest) -> Result<Pin> {
        Ok(Pin {
            generation: m.generation,
            digest: self.objects.stage_object(
                &serde_json::to_vec(m).map_err(|_| "ordered manifest encode")?,
                MANIFEST_LIMIT,
            )?,
        })
    }
    fn genesis(&self) -> Result<Pin> {
        self.stage_manifest(&OrderedManifest {
            format: FORMAT.into(),
            store: hex::encode(self.objects.store),
            generation: 0,
            previous: None,
            root: None,
        })
    }
    fn read_node(&self, b: &Bounds, d: u8, r: &PageRef) -> Result<Node> {
        let bytes = self
            .objects
            .read_object(&r.digest, PAGE_LIMIT + HEAD + 16)?;
        if bytes.len() <= HEAD + 16
            || &bytes[..8] != MAGIC
            || bytes[8..24] != self.objects.store
            || bytes[24..32] != r.generation.to_le_bytes()
            || bytes[32] != d
            || bytes[33..65] != b.digest()?
        {
            return Err("ordered node identity mismatch".into());
        }
        let mut plain = Zeroizing::new(bytes[HEAD..bytes.len() - 16].to_vec());
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| "ordered key")?;
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&bytes[65..77]),
                &bytes[..HEAD],
                &mut *plain,
                aes_gcm::Tag::from_slice(&bytes[bytes.len() - 16..]),
            )
            .map_err(|_| "ordered authentication")?;
        let node: Node = serde_json::from_slice(&plain).map_err(|_| "ordered node decode")?;
        if Zeroizing::new(serde_json::to_vec(&node).map_err(|_| "ordered node encode")?).as_slice()
            != plain.as_slice()
        {
            return Err("noncanonical ordered node".into());
        }
        match &node {
            Node::Leaf { rows } => {
                if rows.is_empty()
                    || rows.len() > PAGE_ROWS
                    || rows
                        .iter()
                        .any(|(k, v)| !valid_key(k) || !valid_value(v) || !b.contains(k))
                {
                    return Err("invalid ordered leaf".into());
                }
            }
            Node::Branch {
                separator,
                left,
                right,
            } => {
                b.split(separator)?;
                if d >= DEPTH
                    || (left.is_none() && right.is_none())
                    || !valid_ref(left, r.generation)
                    || !valid_ref(right, r.generation)
                {
                    return Err("invalid ordered branch".into());
                }
            }
        }
        Ok(node)
    }
    fn stage_node(&self, b: &Bounds, d: u8, g: u64, node: &Node) -> Result<PageRef> {
        let mut plain = Zeroizing::new(serde_json::to_vec(node).map_err(|_| "ordered encode")?);
        if plain.len() > PAGE_LIMIT {
            return Err("ordered payload quota".into());
        }
        let mut bytes = Vec::with_capacity(HEAD + plain.len() + 16);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.objects.store);
        bytes.extend_from_slice(&g.to_le_bytes());
        bytes.push(d);
        bytes.extend_from_slice(&b.digest()?);
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        bytes.extend_from_slice(&nonce);
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| "ordered key")?;
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &bytes, &mut *plain)
            .map_err(|_| "ordered encrypt")?;
        bytes.extend_from_slice(&plain);
        bytes.extend_from_slice(&tag);
        Ok(PageRef {
            generation: g,
            digest: self.objects.stage_object(&bytes, PAGE_LIMIT + HEAD + 16)?,
        })
    }
    fn build(&self, b: &Bounds, d: u8, g: u64, rows: Rows) -> Result<Option<PageRef>> {
        if rows.is_empty() {
            return Ok(None);
        }
        let node = Node::Leaf { rows };
        let Node::Leaf { rows } = &node else {
            unreachable!()
        };
        if rows.len() <= PAGE_ROWS
            && Zeroizing::new(serde_json::to_vec(&node).map_err(|_| "ordered leaf encode")?).len()
                <= PAGE_LIMIT
        {
            return Ok(Some(self.stage_node(b, d, g, &node)?));
        }
        if d >= DEPTH || rows.len() < 2 {
            return Err("ordered split quota".into());
        }
        let separator = rows.keys().nth(rows.len() / 2).unwrap().clone();
        let Node::Leaf { mut rows } = node else {
            unreachable!()
        };
        let right_rows = rows.split_off(&separator);
        let (l, r) = b.split(&separator)?;
        let left = self.build(&l, d + 1, g, rows)?;
        let right = self.build(&r, d + 1, g, right_rows)?;
        Ok(Some(self.stage_node(
            b,
            d,
            g,
            &Node::Branch {
                separator,
                left,
                right,
            },
        )?))
    }
    // Inspect only touched paths before staging any mutations.
    fn needs_rebalance(
        &self,
        b: &Bounds,
        d: u8,
        r: &PageRef,
        changes: &[&Mutation],
    ) -> Result<bool> {
        if changes.is_empty() {
            return Ok(false);
        }
        match self.read_node(b, d, r)? {
            Node::Leaf { .. } => Ok(d >= REBALANCE_DEPTH),
            Node::Branch {
                separator,
                left,
                right,
            } => {
                if d >= REBALANCE_DEPTH {
                    return Ok(true);
                }
                let (l, h) = b.split(&separator)?;
                let (lc, rc): (Vec<_>, Vec<_>) = changes
                    .iter()
                    .copied()
                    .partition(|c| key(c) < separator.as_str());
                if let Some(r) = left {
                    if self.needs_rebalance(&l, d + 1, &r, &lc)? {
                        return Ok(true);
                    }
                }
                if let Some(r) = right {
                    if self.needs_rebalance(&h, d + 1, &r, &rc)? {
                        return Ok(true);
                    }
                }
                Ok(d + 1 >= REBALANCE_DEPTH && (!lc.is_empty() || !rc.is_empty()))
            }
        }
    }
    fn collect_rebuild(
        &self,
        b: &Bounds,
        d: u8,
        r: &PageRef,
        rows: &mut Rows,
        bytes: &mut usize,
        nodes: &mut usize,
    ) -> Result<()> {
        *nodes += 1;
        if *nodes > REBUILD_NODES {
            return Err("ordered rebalance node quota".into());
        }
        match self.read_node(b, d, r)? {
            Node::Leaf { rows: leaf } => {
                for (k, v) in leaf {
                    *bytes = bytes
                        .checked_add(k.len() + v.len() + 128)
                        .ok_or("ordered rebalance size overflow")?;
                    if *bytes > REBUILD_BYTES || rows.len() >= REBUILD_ROWS {
                        return Err("ordered rebalance capacity exceeded".into());
                    }
                    if rows.insert(k, v).is_some() {
                        return Err("duplicate ordered rebuild key".into());
                    }
                }
            }
            Node::Branch {
                separator,
                left,
                right,
            } => {
                let (l, h) = b.split(&separator)?;
                if let Some(r) = left {
                    self.collect_rebuild(&l, d + 1, &r, rows, bytes, nodes)?;
                }
                if let Some(r) = right {
                    self.collect_rebuild(&h, d + 1, &r, rows, bytes, nodes)?;
                }
            }
        }
        Ok(())
    }
    fn rebalance(
        &self,
        b: &Bounds,
        d: u8,
        g: u64,
        r: &PageRef,
        changes: Vec<Mutation>,
    ) -> Result<Option<PageRef>> {
        let mut rows = Rows::new();
        self.collect_rebuild(b, d, r, &mut rows, &mut 0, &mut 0)?;
        for c in changes {
            match c {
                Mutation::Put(k, v) => {
                    rows.insert(k, v);
                }
                Mutation::Delete(k) => {
                    if rows.remove(&k).is_none() {
                        return Err("missing ordered delete key".into());
                    }
                }
            }
        }
        let size = rows
            .iter()
            .try_fold(0usize, |sum, (k, v)| {
                sum.checked_add(k.len() + v.len() + 128)
            })
            .ok_or("ordered rebalance size overflow")?;
        if rows.len() > REBUILD_ROWS || size > REBUILD_BYTES {
            return Err("ordered rebalance capacity exceeded".into());
        }
        self.build(b, d, g, rows)
    }
    fn apply(
        &self,
        b: &Bounds,
        d: u8,
        g: u64,
        old: Option<PageRef>,
        changes: Vec<Mutation>,
    ) -> Result<Option<PageRef>> {
        if changes.is_empty() {
            return Ok(old);
        }
        match old.as_ref().map(|r| self.read_node(b, d, r)).transpose()? {
            Some(Node::Branch {
                separator,
                left,
                right,
            }) => {
                let (l, r) = b.split(&separator)?;
                let (lc, rc): (Vec<_>, Vec<_>) = changes
                    .into_iter()
                    .partition(|c| key(c) < separator.as_str());
                let left = self.apply(&l, d + 1, g, left, lc)?;
                let right = self.apply(&r, d + 1, g, right, rc)?;
                if left.is_none() && right.is_none() {
                    Ok(None)
                } else {
                    Ok(Some(self.stage_node(
                        b,
                        d,
                        g,
                        &Node::Branch {
                            separator,
                            left,
                            right,
                        },
                    )?))
                }
            }
            leaf => {
                let mut rows = match leaf {
                    Some(Node::Leaf { rows }) => rows,
                    None => Rows::new(),
                    _ => unreachable!(),
                };
                for c in changes {
                    match c {
                        Mutation::Put(k, v) => {
                            rows.insert(k, v);
                        }
                        Mutation::Delete(k) => {
                            if rows.remove(&k).is_none() {
                                return Err("missing ordered delete key".into());
                            }
                        }
                    }
                }
                self.build(b, d, g, rows)
            }
        }
    }
    fn stage(&self, p: &Pin, changes: Vec<Mutation>) -> Result<Pin> {
        if changes.is_empty() || changes.len() > 64 {
            return Err("ordered mutation quota".into());
        }
        let mut keys = BTreeSet::new();
        for c in &changes {
            if !valid_key(key(c))
                || !keys.insert(key(c))
                || matches!(c,Mutation::Put(_,v) if !valid_value(v))
            {
                return Err("invalid ordered mutation".into());
            }
        }
        let mut m = self.manifest(p)?;
        let g = m
            .generation
            .checked_add(1)
            .ok_or("ordered generation overflow")?;
        let bounds = Bounds::default();
        let refs = changes.iter().collect::<Vec<_>>();
        let rebuild = if let Some(r) = &m.root {
            self.needs_rebalance(&bounds, 0, r, &refs)?
        } else {
            false
        };
        m.root = if rebuild {
            self.rebalance(
                &bounds,
                0,
                g,
                m.root.as_ref().ok_or("missing rebalance root")?,
                changes,
            )?
        } else {
            self.apply(&bounds, 0, g, m.root, changes)?
        };
        m.generation = g;
        m.previous = Some(p.digest.clone());
        self.stage_manifest(&m)
    }
    fn get(&self, p: &Pin, k: &str) -> Result<Option<String>> {
        if !valid_key(k) {
            return Err("invalid ordered key".into());
        }
        let mut r = self.manifest(p)?.root;
        let mut b = Bounds::default();
        let mut d = 0;
        while let Some(node) = r {
            match self.read_node(&b, d, &node)? {
                Node::Leaf { mut rows } => return Ok(rows.remove(k)),
                Node::Branch {
                    separator,
                    left,
                    right,
                } => {
                    let (l, h) = b.split(&separator)?;
                    if k < separator.as_str() {
                        b = l;
                        r = left;
                    } else {
                        b = h;
                        r = right;
                    }
                    d += 1;
                }
            }
        }
        Ok(None)
    }
    fn visit(&self, b: &Bounds, d: u8, r: &PageRef, q: &mut RangeRead<'_>) -> Result<()> {
        if q.rows.len() > q.limit || !b.overlaps(q.lo, q.hi, q.after) {
            return Ok(());
        }
        q.nodes += 1;
        if q.nodes > RANGE_NODES {
            return Err("range node quota".into());
        }
        match self.read_node(b, d, r)? {
            Node::Leaf { rows } => {
                for (k, v) in rows {
                    if q.lo.is_some_and(|l| k.as_str() < l)
                        || q.after.is_some_and(|a| k.as_str() <= a)
                    {
                        continue;
                    }
                    if q.hi.is_some_and(|h| k.as_str() >= h) {
                        break;
                    }
                    q.rows.push((k, v));
                    if q.rows.len() > q.limit {
                        break;
                    }
                }
            }
            Node::Branch {
                separator,
                left,
                right,
            } => {
                let (l, h) = b.split(&separator)?;
                if let Some(r) = left {
                    self.visit(&l, d + 1, &r, q)?;
                }
                if let Some(r) = right {
                    self.visit(&h, d + 1, &r, q)?;
                }
            }
        }
        Ok(())
    }
    // Range [lo, hi), ascending. Cursor is internal and tied to immutable pin
    // and query bounds; do not deserialize arbitrary client cursor tokens.
    fn range(
        &self,
        p: &Pin,
        lo: Option<&str>,
        hi: Option<&str>,
        limit: usize,
        cursor: Option<&Cursor>,
    ) -> Result<RangePage> {
        if !(1..=RANGE_LIMIT).contains(&limit)
            || lo.is_some_and(|v| !valid_key(v))
            || hi.is_some_and(|v| !valid_key(v))
            || matches!((lo,hi),(Some(l),Some(h)) if l>=h)
        {
            return Err("invalid range".into());
        }
        if let Some(c) = cursor {
            if &c.pin != p
                || c.lower.as_deref() != lo
                || c.upper.as_deref() != hi
                || !valid_key(&c.after)
                || lo.is_some_and(|l| c.after.as_str() < l)
                || hi.is_some_and(|h| c.after.as_str() >= h)
            {
                return Err("stale or invalid range cursor".into());
            }
        }
        let mut q = RangeRead {
            lo,
            hi,
            after: cursor.map(|c| c.after.as_str()),
            limit,
            rows: Vec::new(),
            nodes: 0,
        };
        if let Some(root) = self.manifest(p)?.root {
            self.visit(&Bounds::default(), 0, &root, &mut q)?;
        }
        let next = if q.rows.len() > limit {
            q.rows.pop();
            Some(Cursor {
                pin: p.clone(),
                lower: lo.map(str::to_string),
                upper: hi.map(str::to_string),
                after: q.rows.last().unwrap().0.clone(),
            })
        } else {
            None
        };
        Ok(RangePage { rows: q.rows, next })
    }
    fn scan(&self, b: &Bounds, d: u8, r: &PageRef, n: &mut usize, count: &mut usize) -> Result<()> {
        *n += 1;
        if *n > MAX_NODES {
            return Err("ordered node count quota".into());
        }
        match self.read_node(b, d, r)? {
            Node::Leaf { rows } => {
                *count += rows.len();
                if *count > MAX_ROWS {
                    return Err("ordered row quota".into());
                }
            }
            Node::Branch {
                separator,
                left,
                right,
            } => {
                let (l, h) = b.split(&separator)?;
                if let Some(r) = left {
                    self.scan(&l, d + 1, &r, n, count)?;
                }
                if let Some(r) = right {
                    self.scan(&h, d + 1, &r, n, count)?;
                }
            }
        }
        Ok(())
    }
    fn verify_all(&self, p: &Pin) -> Result<usize> {
        let mut n = 0;
        let mut count = 0;
        if let Some(r) = self.manifest(p)?.root {
            self.scan(&Bounds::default(), 0, &r, &mut n, &mut count)?;
        }
        Ok(count)
    }
}
impl WitnessStore for OrderedStore {
    fn id(&self) -> [u8; 16] {
        self.objects.store
    }
    fn prefix(&self) -> &str {
        "pg3-"
    }
    fn genesis(&self) -> Result<Pin> {
        self.genesis()
    }
    fn previous(&self, p: &Pin) -> Result<Option<String>> {
        Ok(self.manifest(p)?.previous)
    }
    fn stage(&self, p: &Pin, c: Vec<Mutation>) -> Result<Pin> {
        self.stage(p, c)
    }
    fn get(&self, p: &Pin, k: &str) -> Result<Option<String>> {
        self.get(p, k)
    }
    fn verify_all(&self, p: &Pin) -> Result<usize> {
        self.verify_all(p)
    }
}
impl WitnessedPages<OrderedStore> {
    // A continuation is valid only while its Witness root remains current.
    pub(super) fn range(
        &self,
        lo: Option<&str>,
        hi: Option<&str>,
        limit: usize,
        cursor: Option<&Cursor>,
    ) -> Result<RangePage> {
        let p = self.current()?;
        let result = self.store.range(&p, lo, hi, limit, cursor)?;
        self.witness.verify(&Self::state(&p))?;
        Ok(result)
    }
}
// Example secondary integer key: lexicographically ordered signed values,
// then unique record key. Caller must maintain entries atomically with records.
fn int_index_key(index: &str, value: i64, id: &str) -> Result<String> {
    if index.is_empty()
        || index.len() > 48
        || !index
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_')
        || !valid_key(id)
    {
        return Err("invalid index identity".into());
    }
    let k = format!(
        "idx/{index}/{:016x}/{}",
        (value as u64) ^ (1u64 << 63),
        hex::encode(id.as_bytes())
    );
    if !valid_key(&k) {
        return Err("index key quota".into());
    }
    Ok(k)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering::Relaxed;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let p =
                std::env::temp_dir().join(format!("un0-ordered-{:016x}", rand::random::<u64>()));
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
    fn ordered_ranges_cursor_and_cow() {
        let f = Fixture::new();
        let s = OrderedStore::open(&f.0, [81; 16], &[82; 32]).unwrap();
        let mut p = s.genesis().unwrap();
        // Interleave low/high values rather than only ascending inserts.
        for batch in 0..16 {
            p = s
                .stage(
                    &p,
                    (batch..1024)
                        .step_by(16)
                        .map(|i| Mutation::Put(format!("items/{i:04}"), format!("{i}")))
                        .collect(),
                )
                .unwrap();
        }
        assert_eq!(s.verify_all(&p).unwrap(), 1024);
        s.objects.objects_read.store(0, Relaxed);
        s.objects.bytes_read.store(0, Relaxed);
        let first = s
            .range(&p, Some("items/0400"), Some("items/0500"), 17, None)
            .unwrap();
        let point_objects = s.objects.objects_read.swap(0, Relaxed);
        let point_bytes = s.objects.bytes_read.swap(0, Relaxed);
        assert_eq!(first.rows.len(), 17);
        assert_eq!(first.rows[0].0, "items/0400");
        let mut cursor = first.next.clone();
        let mut all = first.rows;
        while let Some(c) = cursor {
            let page = s
                .range(&p, Some("items/0400"), Some("items/0500"), 17, Some(&c))
                .unwrap();
            all.extend(page.rows);
            cursor = page.next;
        }
        assert_eq!(
            all.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
            (400..500)
                .map(|i| format!("items/{i:04}"))
                .collect::<Vec<_>>()
        );
        assert!(
            s.range(
                &p,
                Some("items/0401"),
                Some("items/0500"),
                17,
                first.next.as_ref()
            )
            .is_err()
        );
        assert!(s.range(&p, Some("z"), Some("a"), 17, None).is_err());
        assert!(s.range(&p, None, None, 101, None).is_err());
        assert!(
            s.range(&p, Some("z"), None, 5, None)
                .unwrap()
                .rows
                .is_empty()
        );
        assert_eq!(
            s.range(&p, Some("items/0400"), Some("items/0401"), 1, None)
                .unwrap()
                .next,
            None
        );
        s.objects.objects_read.store(0, Relaxed);
        s.objects.bytes_read.store(0, Relaxed);
        assert_eq!(s.verify_all(&p).unwrap(), 1024);
        let full_objects = s.objects.objects_read.swap(0, Relaxed);
        let full_bytes = s.objects.bytes_read.swap(0, Relaxed);
        assert!(point_objects < full_objects && point_bytes < full_bytes);
        let next = s
            .stage(
                &p,
                vec![
                    Mutation::Delete("items/0400".into()),
                    Mutation::Put("items/0401".into(), "new".into()),
                ],
            )
            .unwrap();
        assert!(
            s.range(
                &next,
                Some("items/0400"),
                Some("items/0500"),
                17,
                first.next.as_ref()
            )
            .is_err()
        );
        assert_eq!(s.get(&p, "items/0400").unwrap().as_deref(), Some("400"));
        assert_eq!(s.get(&next, "items/0400").unwrap(), None);
        assert_eq!(s.get(&next, "items/0401").unwrap().as_deref(), Some("new"));
        let root = s.manifest(&next).unwrap().root.unwrap();
        let Node::Branch {
            separator,
            left,
            right,
        } = s.read_node(&Bounds::default(), 0, &root).unwrap()
        else {
            panic!("branch required")
        };
        let (l, h) = Bounds::default().split(&separator).unwrap();
        if let Some(r) = left {
            assert!(s.read_node(&h, 1, &r).is_err());
        }
        if let Some(r) = right {
            assert!(s.read_node(&l, 1, &r).is_err());
        }
        println!(
            "D0S_ORDERED_RANGE_1024_IO page_objects={point_objects} page_bytes={point_bytes} full_objects={full_objects} full_bytes={full_bytes}"
        );
    }
    #[test]
    fn signed_integer_index_order_and_atomic_pair() {
        let f = Fixture::new();
        let s = OrderedStore::open(&f.0, [83; 16], &[84; 32]).unwrap();
        let p0 = s.genesis().unwrap();
        let values = [i64::MIN, -9, -1, 0, 7, i64::MAX];
        let mut changes = Vec::new();
        for (i, v) in values.iter().enumerate() {
            let id = format!("row/{i}");
            changes.push(Mutation::Put(id.clone(), v.to_string()));
            changes.push(Mutation::Put(int_index_key("amount", *v, &id).unwrap(), id));
        }
        let p1 = s.stage(&p0, changes).unwrap();
        let range = s
            .range(&p1, Some("idx/amount/"), Some("idx/amount0"), 100, None)
            .unwrap();
        assert_eq!(
            range
                .rows
                .iter()
                .map(|(_, id)| id.clone())
                .collect::<Vec<_>>(),
            (0..6).map(|i| format!("row/{i}")).collect::<Vec<_>>()
        );
        let old = int_index_key("amount", 7, "row/4").unwrap();
        let new = int_index_key("amount", -9, "row/4").unwrap();
        let p2 = s
            .stage(
                &p1,
                vec![
                    Mutation::Put("row/4".into(), "-9".into()),
                    Mutation::Delete(old.clone()),
                    Mutation::Put(new.clone(), "row/4".into()),
                ],
            )
            .unwrap();
        assert_eq!(s.get(&p2, &old).unwrap(), None);
        assert_eq!(s.get(&p2, &new).unwrap().as_deref(), Some("row/4"));
        assert_eq!(s.get(&p1, "row/4").unwrap().as_deref(), Some("7"));
        assert_eq!(s.get(&p2, "row/4").unwrap().as_deref(), Some("-9"));
        let lower = format!("idx/amount/{:016x}/", (-9i64 as u64) ^ (1u64 << 63));
        let upper = format!("idx/amount/{:016x}/", (-8i64 as u64) ^ (1u64 << 63));
        let equal = s.range(&p2, Some(&lower), Some(&upper), 10, None).unwrap();
        assert_eq!(equal.rows.len(), 2);
        assert!(
            s.stage(
                &p2,
                vec![
                    Mutation::Put("row/4".into(), "bad".into()),
                    Mutation::Delete(old)
                ]
            )
            .is_err()
        );
        assert_eq!(s.get(&p2, "row/4").unwrap().as_deref(), Some("-9"));
        println!("D0S_ORDERED_SIGNED_INDEX_PAIR_PASS");
    }
}

pub(super) fn witness_probe(
    root: &Path,
    id: [u8; 16],
    binding: Binding,
) -> Result<WitnessedPages<OrderedStore>> {
    let s = WitnessedPages::open(OrderedStore::open(root, id, &[63; 32])?, binding)?;
    let p0 = s.enroll()?;
    let p1 = s.transact(
        &p0,
        (0..6)
            .map(|i| Mutation::Put(format!("ordered/{i}"), i.to_string()))
            .collect(),
    )?;
    let page = s.range(None, None, 2, None)?;
    assert_eq!(
        page.rows
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>(),
        vec!["ordered/0", "ordered/1"]
    );
    let next = s.range(None, None, 2, page.next.as_ref())?;
    assert_eq!(next.rows[0].0, "ordered/2");
    let pending = s.prepare(
        &p1,
        vec![
            Mutation::Delete("ordered/0".into()),
            Mutation::Put("ordered/1".into(), "updated".into()),
        ],
    )?;
    assert!(s.range(None, None, 2, next.next.as_ref()).is_err());
    s.resolve(&pending, true)?;
    assert!(s.range(None, None, 2, page.next.as_ref()).is_err());
    assert_eq!(s.range(None, None, 10, None)?.rows.len(), 5);
    println!("D0S_ORDERED_WITNESS_STALE_CURSOR_PENDING_PASS");
    Ok(s)
}

#[cfg(test)]
mod rebalance_tests {
    use super::*;
    fn depth(s: &OrderedStore, b: &Bounds, d: u8, r: &PageRef) -> Result<u8> {
        match s.read_node(b, d, r)? {
            Node::Leaf { .. } => Ok(d),
            Node::Branch {
                separator,
                left,
                right,
            } => {
                let (l, h) = b.split(&separator)?;
                let a = left
                    .as_ref()
                    .map(|r| depth(s, &l, d + 1, r))
                    .transpose()?
                    .unwrap_or(d);
                let z = right
                    .as_ref()
                    .map(|r| depth(s, &h, d + 1, r))
                    .transpose()?
                    .unwrap_or(d);
                Ok(a.max(z))
            }
        }
    }
    #[test]
    fn monotonic_insert_rebalance_preserves_history_and_range() {
        let path = std::env::temp_dir().join(format!("un0-balance-{:016x}", rand::random::<u64>()));
        fs::create_dir(&path).unwrap();
        struct Clean(PathBuf);
        impl Drop for Clean {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _clean = Clean(path.clone());
        let s = OrderedStore::open(&path, [85; 16], &[86; 32]).unwrap();
        let mut p = s.genesis().unwrap();
        let mut previous_depth = 0;
        let mut rebuilds = 0;
        let mut max_depth = 0;
        let mut historic = None;
        for batch in 0..64 {
            let next = s
                .stage(
                    &p,
                    (batch * 64..(batch + 1) * 64)
                        .map(|i| Mutation::Put(format!("seq/{i:05}"), i.to_string()))
                        .collect(),
                )
                .unwrap();
            let m = s.manifest(&next).unwrap();
            let d = depth(&s, &Bounds::default(), 0, m.root.as_ref().unwrap()).unwrap();
            if d < previous_depth {
                rebuilds += 1;
                historic = Some((p.clone(), batch * 64));
            }
            previous_depth = d;
            max_depth = max_depth.max(d);
            p = next;
        }
        assert!(rebuilds > 0);
        assert!(max_depth <= REBALANCE_DEPTH);
        assert_eq!(s.verify_all(&p).unwrap(), 4096);
        let (old, n) = historic.unwrap();
        assert_eq!(s.verify_all(&old).unwrap(), n);
        assert_eq!(s.get(&old, &format!("seq/{n:05}")).unwrap(), None);
        let mut cursor = None;
        let mut got = Vec::new();
        loop {
            let page = s
                .range(
                    &p,
                    Some("seq/03000"),
                    Some("seq/03250"),
                    100,
                    cursor.as_ref(),
                )
                .unwrap();
            got.extend(page.rows);
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        assert_eq!(
            got,
            (3000..3250)
                .map(|i| (format!("seq/{i:05}"), i.to_string()))
                .collect::<Vec<_>>()
        );
        let changed = s
            .stage(
                &p,
                vec![
                    Mutation::Delete("seq/03000".into()),
                    Mutation::Put("seq/03001".into(), "changed".into()),
                ],
            )
            .unwrap();
        assert_eq!(s.verify_all(&changed).unwrap(), 4095);
        assert_eq!(s.get(&changed, "seq/03000").unwrap(), None);
        assert_eq!(
            s.get(&changed, "seq/03001").unwrap().as_deref(),
            Some("changed")
        );
        assert_eq!(s.get(&p, "seq/03000").unwrap().as_deref(), Some("3000"));
        // Force an explicit rebuild plan failure and ensure previous pin is unchanged.
        let root = s.manifest(&p).unwrap().root.unwrap();
        assert!(
            s.rebalance(
                &Bounds::default(),
                0,
                p.generation + 1,
                &root,
                vec![Mutation::Delete("seq/missing".into())]
            )
            .is_err()
        );
        assert_eq!(s.verify_all(&p).unwrap(), 4096);
        println!(
            "D0S_ORDERED_REBALANCE_4096_PASS rebuilds={rebuilds} max_depth={max_depth} final_depth={previous_depth}"
        );
    }
}
