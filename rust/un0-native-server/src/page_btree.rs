//! Test-only locally split multiway ordered tree. V4 has its own object format.
use super::*;
#[path = "page_indexed.rs"]
mod page_indexed;
#[cfg(test)]
pub(super) use page_indexed::{
    witness_adapter_probe, witness_index_probe, witness_migration_probe, witness_evolution_probe,
};
#[path = "page_verified_cache.rs"]
mod page_verified_cache;
const MAGIC: &[u8; 8] = b"D0SBTR04";
const FORMAT: &str = "D0S_BTREE_MANIFEST_V4";
const HEAD: usize = 45; // magic, store, generation, height, nonce
const FANOUT: usize = 16;
const LEAF_ROWS: usize = 128;
const MAX_HEIGHT: u8 = 12;
const MAX_ROWS: usize = 1_000_000;
#[cfg(test)]
const SCALE_ROWS: usize = 4_000_002;
const MAX_NODES: usize = 131071;
const RANGE_NODES: usize = 4096;
const RANGE_LIMIT: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Child {
    page: PageRef,
    min: String,
    max: String,
    height: u8,
    count: usize,
}
impl Child {
    fn valid(&self, g: u64, max_rows: usize) -> bool {
        self.page.generation > 0
            && self.page.generation <= g
            && valid_hash(&self.page.digest)
            && valid_key(&self.min)
            && valid_key(&self.max)
            && self.min <= self.max
            && self.height <= MAX_HEIGHT
            && (1..=max_rows).contains(&self.count)
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest4 {
    format: String,
    store: String,
    generation: u64,
    previous: Option<String>,
    root: Option<PageRef>,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
enum Node {
    Leaf { rows: Rows },
    Branch { children: Vec<Child> },
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Cursor {
    pin: Pin,
    lower: Option<String>,
    upper: Option<String>,
    after: String,
}
struct RangePage {
    rows: Vec<(String, String)>,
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
fn key(c: &Mutation) -> &str {
    match c {
        Mutation::Put(k, _) | Mutation::Delete(k) => k,
    }
}
fn metadata(node: &Node, g: u64, max_rows: usize) -> Result<(String, String, u8, usize)> {
    match node {
        Node::Leaf { rows } => {
            if rows.is_empty()
                || rows.len() > LEAF_ROWS
                || rows.iter().any(|(k, v)| !valid_key(k) || !valid_value(v))
            {
                return Err("invalid btree leaf".into());
            }
            Ok((
                rows.first_key_value().unwrap().0.clone(),
                rows.last_key_value().unwrap().0.clone(),
                0,
                rows.len(),
            ))
        }
        Node::Branch { children } => {
            if children.is_empty()
                || children.len() > FANOUT
                || children.iter().any(|c| !c.valid(g, max_rows))
            {
                return Err("invalid btree children".into());
            }
            let h = children[0]
                .height
                .checked_add(1)
                .ok_or("btree height overflow")?;
            if h > MAX_HEIGHT
                || children.iter().any(|c| c.height + 1 != h)
                || children.windows(2).any(|w| w[0].max >= w[1].min)
            {
                return Err("btree child ordering or height".into());
            }
            let count = children
                .iter()
                .try_fold(0usize, |sum, c| sum.checked_add(c.count))
                .ok_or("btree count overflow")?;
            if count > max_rows {
                return Err("btree row quota".into());
            }
            Ok((
                children[0].min.clone(),
                children.last().unwrap().max.clone(),
                h,
                count,
            ))
        }
    }
}
pub(super) struct BTreeStore {
    objects: PageStore,
    key: Zeroizing<[u8; 32]>,
    max_rows: usize,
}
impl BTreeStore {
    pub(super) fn open(root: &Path, id: [u8; 16], master: &[u8; 32]) -> Result<Self> {
        let objects = PageStore::open(root, id, master)?;
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&id), master)
            .expand(b"D0S/pages/btree/v4/aes256gcm", &mut *key)
            .map_err(|_| "btree key")?;
        Ok(Self {
            objects,
            key,
            max_rows: MAX_ROWS,
        })
    }
    // Explicit test-only scale profile, not selectable from runtime or Witness configuration.
    #[cfg(test)]
    fn open_scale(root: &Path, id: [u8; 16], master: &[u8; 32]) -> Result<Self> {
        let mut s = Self::open(root, id, master)?;
        s.max_rows = SCALE_ROWS;
        Ok(s)
    }
    fn manifest(&self, p: &Pin) -> Result<Manifest4> {
        let bytes = self.objects.read_object(&p.digest, MANIFEST_LIMIT)?;
        let m: Manifest4 = serde_json::from_slice(&bytes).map_err(|_| "btree manifest decode")?;
        if serde_json::to_vec(&m).map_err(|_| "btree manifest encode")? != bytes
            || m.format != FORMAT
            || m.store != hex::encode(self.objects.store)
            || m.generation != p.generation
            || (m.generation == 0 && (m.previous.is_some() || m.root.is_some()))
            || (m.generation > 0 && !m.previous.as_deref().is_some_and(valid_hash))
            || m.root.as_ref().is_some_and(|r| {
                r.generation == 0 || r.generation > m.generation || !valid_hash(&r.digest)
            })
        {
            return Err("invalid btree manifest".into());
        }
        Ok(m)
    }
    fn stage_manifest(&self, m: &Manifest4) -> Result<Pin> {
        Ok(Pin {
            generation: m.generation,
            digest: self.objects.stage_object(
                &serde_json::to_vec(m).map_err(|_| "btree manifest encode")?,
                MANIFEST_LIMIT,
            )?,
        })
    }
    fn genesis(&self) -> Result<Pin> {
        self.stage_manifest(&Manifest4 {
            format: FORMAT.into(),
            store: hex::encode(self.objects.store),
            generation: 0,
            previous: None,
            root: None,
        })
    }
    fn read_root(&self, p: &PageRef) -> Result<(Child, Node)> {
        let bytes = self
            .objects
            .read_object(&p.digest, PAGE_LIMIT + HEAD + 16)?;
        if bytes.len() <= HEAD + 16
            || &bytes[..8] != MAGIC
            || bytes[8..24] != self.objects.store
            || bytes[24..32] != p.generation.to_le_bytes()
            || bytes[32] > MAX_HEIGHT
        {
            return Err("btree node identity mismatch".into());
        }
        let mut plain = Zeroizing::new(bytes[HEAD..bytes.len() - 16].to_vec());
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| "btree key")?;
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&bytes[33..45]),
                &bytes[..HEAD],
                &mut *plain,
                aes_gcm::Tag::from_slice(&bytes[bytes.len() - 16..]),
            )
            .map_err(|_| "btree authentication")?;
        let node: Node = serde_json::from_slice(&plain).map_err(|_| "btree node decode")?;
        if Zeroizing::new(serde_json::to_vec(&node).map_err(|_| "btree encode")?).as_slice()
            != plain.as_slice()
        {
            return Err("noncanonical btree node".into());
        }
        let (min, max, height, count) = metadata(&node, p.generation, self.max_rows)?;
        if height != bytes[32] {
            return Err("btree height mismatch".into());
        }
        Ok((
            Child {
                page: p.clone(),
                min,
                max,
                height,
                count,
            },
            node,
        ))
    }
    fn read(&self, c: &Child) -> Result<Node> {
        let (actual, node) = self.read_root(&c.page)?;
        if &actual != c {
            return Err("btree reference metadata mismatch".into());
        }
        Ok(node)
    }
    fn root(&self, p: &Pin) -> Result<Option<Child>> {
        self.manifest(p)?
            .root
            .as_ref()
            .map(|r| self.read_root(r).map(|(c, _)| c))
            .transpose()
    }
    fn write(&self, g: u64, node: Node) -> Result<Child> {
        let (min, max, height, count) = metadata(&node, g, self.max_rows)?;
        let mut plain = Zeroizing::new(serde_json::to_vec(&node).map_err(|_| "btree encode")?);
        if plain.len() > PAGE_LIMIT {
            return Err("btree node quota".into());
        }
        let mut bytes = Vec::with_capacity(HEAD + plain.len() + 16);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.objects.store);
        bytes.extend_from_slice(&g.to_le_bytes());
        bytes.push(height);
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        bytes.extend_from_slice(&nonce);
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| "btree key")?;
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &bytes, &mut *plain)
            .map_err(|_| "btree encrypt")?;
        bytes.extend_from_slice(&plain);
        bytes.extend_from_slice(&tag);
        Ok(Child {
            page: PageRef {
                digest: self.objects.stage_object(&bytes, PAGE_LIMIT + HEAD + 16)?,
                generation: g,
            },
            min,
            max,
            height,
            count,
        })
    }
    // Split only an affected leaf, using count median and serialized byte quota.
    fn leaves(&self, g: u64, rows: Rows) -> Result<Vec<Child>> {
        if rows.is_empty() {
            return Ok(vec![]);
        }
        let leaf = Node::Leaf { rows };
        let Node::Leaf { rows } = &leaf else {
            unreachable!()
        };
        if rows.len() <= LEAF_ROWS
            && Zeroizing::new(serde_json::to_vec(&leaf).map_err(|_| "btree leaf encode")?).len()
                <= PAGE_LIMIT
        {
            return Ok(vec![self.write(g, leaf)?]);
        }
        if rows.len() < 2 {
            return Err("btree single row too large".into());
        }
        let split = rows.keys().nth(rows.len() / 2).unwrap().clone();
        let Node::Leaf { mut rows } = leaf else {
            unreachable!()
        };
        let right = rows.split_off(&split);
        let mut result = self.leaves(g, rows)?;
        result.extend(self.leaves(g, right)?);
        Ok(result)
    }
    // Split one affected branch into balanced-size groups at its existing level.
    fn branches(&self, g: u64, children: Vec<Child>) -> Result<Vec<Child>> {
        if children.is_empty() {
            return Ok(vec![]);
        }
        let groups = children.len().div_ceil(FANOUT);
        let size = children.len().div_ceil(groups);
        let mut iter = children.into_iter();
        let mut result = Vec::with_capacity(groups);
        loop {
            let children: Vec<_> = iter.by_ref().take(size).collect();
            if children.is_empty() {
                break;
            }
            result.push(self.write(g, Node::Branch { children })?);
        }
        Ok(result)
    }
    fn slot(children: &[Child], k: &str) -> usize {
        children
            .partition_point(|c| c.min.as_str() <= k)
            .saturating_sub(1)
    }
    fn apply(&self, g: u64, old: Option<Child>, changes: Vec<Mutation>) -> Result<Vec<Child>> {
        if changes.is_empty() {
            return Ok(old.into_iter().collect());
        }
        match old.as_ref().map(|c| self.read(c)).transpose()? {
            Some(Node::Branch { children }) => {
                let mut groups: Vec<Vec<Mutation>> = (0..children.len()).map(|_| vec![]).collect();
                for change in changes {
                    let slot = Self::slot(&children, key(&change));
                    groups[slot].push(change);
                }
                let mut updated = Vec::new();
                for (child, group) in children.into_iter().zip(groups) {
                    updated.extend(self.apply(g, Some(child), group)?);
                }
                // Keep unary internal nodes at their level. Root collapse is separate.
                self.branches(g, updated)
            }
            leaf => {
                let mut rows = match leaf {
                    Some(Node::Leaf { rows }) => rows,
                    None => Rows::new(),
                    _ => unreachable!(),
                };
                for change in changes {
                    match change {
                        Mutation::Put(k, v) => {
                            rows.insert(k, v);
                        }
                        Mutation::Delete(k) => {
                            if rows.remove(&k).is_none() {
                                return Err("missing btree delete key".into());
                            }
                        }
                    }
                }
                self.leaves(g, rows)
            }
        }
    }
    fn stage(&self, p: &Pin, changes: Vec<Mutation>) -> Result<Pin> {
        if changes.is_empty() || changes.len() > 64 {
            return Err("btree mutation quota".into());
        }
        let mut keys = BTreeSet::new();
        for c in &changes {
            if !valid_key(key(c))
                || !keys.insert(key(c))
                || matches!(c,Mutation::Put(_,v) if !valid_value(v))
            {
                return Err("invalid btree mutation".into());
            }
        }
        let mut m = self.manifest(p)?;
        let g = m
            .generation
            .checked_add(1)
            .ok_or("btree generation overflow")?;
        let old = m
            .root
            .as_ref()
            .map(|r| self.read_root(r).map(|(c, _)| c))
            .transpose()?;
        let mut roots = self.apply(g, old, changes)?;
        while roots.len() > 1 {
            roots = self.branches(g, roots)?;
        }
        let mut root = roots.pop();
        while let Some(c) = &root {
            if c.height == 0 {
                break;
            }
            let Node::Branch { mut children } = self.read(c)? else {
                return Err("invalid btree root".into());
            };
            if children.len() != 1 {
                break;
            }
            root = children.pop();
        }
        m.root = root.map(|c| c.page);
        m.generation = g;
        m.previous = Some(p.digest.clone());
        self.stage_manifest(&m)
    }
    // Offline sorted initialization. Existing encryption and durability path.
    fn bulk_initial<I>(&self, p: &Pin, rows: I) -> Result<Pin>
    where
        I: IntoIterator<Item = (String, String)>,
    {
        let mut m = self.manifest(p)?;
        if m.generation != 0 || m.root.is_some() {
            return Err("bulk requires genesis".into());
        }
        let mut leaf = Rows::new();
        let mut children = Vec::new();
        let mut prev: Option<String> = None;
        let mut count = 0usize;
        for (k, v) in rows {
            if !valid_key(&k) || !valid_value(&v) || prev.as_ref().is_some_and(|old| old >= &k) {
                return Err("bulk unordered duplicate or invalid key".into());
            }
            count += 1;
            if count > self.max_rows {
                return Err("bulk key quota".into());
            }
            prev = Some(k.clone());
            leaf.insert(k, v);
            if leaf.len() == LEAF_ROWS {
                children.extend(self.leaves(1, std::mem::take(&mut leaf))?);
                if children.len() > MAX_NODES {
                    return Err("bulk leaf quota".into());
                }
            }
        }
        children.extend(self.leaves(1, leaf)?);
        if count == 0 {
            return Err("empty bulk input".into());
        }
        let mut total = children.len();
        while children.len() > 1 {
            children = self.branches(1, children)?;
            total = total
                .checked_add(children.len())
                .ok_or("bulk node overflow")?;
            if total > MAX_NODES {
                return Err("bulk node quota".into());
            }
        }
        m.root = children.pop().map(|c| c.page);
        m.generation = 1;
        m.previous = Some(p.digest.clone());
        let out = self.stage_manifest(&m)?;
        if self.verify_all(&out)? != count {
            return Err("bulk count mismatch".into());
        }
        Ok(out)
    }
    // Streaming bottom-up construction: only one leaf and <= FANOUT-1
    // child descriptors per level, never retain the complete leaf list.
    fn bulk_stream<I>(&self, p: &Pin, rows: I) -> Result<Pin>
    where
        I: IntoIterator<Item = Result<(String, String)>>,
    {
        fn push(
            s: &BTreeStore,
            levels: &mut [Vec<Child>],
            c: Child,
            nodes: &mut usize,
        ) -> Result<()> {
            *nodes = nodes.checked_add(1).ok_or("stream node overflow")?;
            if *nodes > MAX_NODES {
                return Err("stream node quota".into());
            }
            let h = c.height as usize;
            let level = levels.get_mut(h).ok_or("stream height quota")?;
            level.push(c);
            if level.len() == FANOUT {
                let children = std::mem::take(level);
                let parent = s.write(1, Node::Branch { children })?;
                push(s, levels, parent, nodes)?;
            }
            Ok(())
        }
        let mut m = self.manifest(p)?;
        if m.generation != 0 || m.root.is_some() {
            return Err("stream requires genesis".into());
        }
        let mut levels: Vec<Vec<Child>> = (0..=MAX_HEIGHT).map(|_| Vec::new()).collect();
        let mut leaf = Rows::new();
        let mut previous: Option<String> = None;
        let mut count = 0usize;
        let mut nodes = 0usize;
        for item in rows {
            let (k, v) = item?;
            if !valid_key(&k) || !valid_value(&v) || previous.as_ref().is_some_and(|x| x >= &k) {
                return Err("stream unordered duplicate or invalid key".into());
            }
            count = count.checked_add(1).ok_or("stream count overflow")?;
            if count > self.max_rows {
                return Err("stream key quota".into());
            }
            previous = Some(k.clone());
            leaf.insert(k, v);
            if leaf.len() == LEAF_ROWS {
                for c in self.leaves(1, std::mem::take(&mut leaf))? {
                    push(self, &mut levels, c, &mut nodes)?;
                }
            }
        }
        for c in self.leaves(1, leaf)? {
            push(self, &mut levels, c, &mut nodes)?;
        }
        if count == 0 {
            return Err("empty stream".into());
        }
        let root = loop {
            let first = levels
                .iter()
                .position(|v| !v.is_empty())
                .ok_or("missing stream root")?;
            if levels.iter().map(Vec::len).sum::<usize>() == 1 {
                break levels[first].pop().unwrap();
            }
            let children = std::mem::take(&mut levels[first]);
            let parent = self.write(1, Node::Branch { children })?;
            push(self, &mut levels, parent, &mut nodes)?;
        };
        m.root = Some(root.page);
        m.generation = 1;
        m.previous = Some(p.digest.clone());
        let out = self.stage_manifest(&m)?;
        if self.verify_all(&out)? != count {
            return Err("stream count mismatch".into());
        }
        Ok(out)
    }

    fn scan_each<F>(&self, p: &Pin, mut visit: F) -> Result<usize>
    where
        F: FnMut(&str, &str) -> Result<()>,
    {
        fn walk<F>(s: &BTreeStore, c: &Child, nodes: &mut usize, visit: &mut F) -> Result<usize>
        where
            F: FnMut(&str, &str) -> Result<()>,
        {
            *nodes += 1;
            if *nodes > MAX_NODES {
                return Err("scan node quota".into());
            }
            let n = match s.read(c)? {
                Node::Leaf { rows } => {
                    for (k, v) in &rows {
                        visit(k, v)?;
                    }
                    rows.len()
                }
                Node::Branch { children } => {
                    let mut n = 0usize;
                    for child in children {
                        n = n
                            .checked_add(walk(s, &child, nodes, visit)?)
                            .ok_or("scan count overflow")?;
                    }
                    n
                }
            };
            if n != c.count {
                return Err("scan count mismatch".into());
            }
            Ok(n)
        }
        match self.root(p)? {
            Some(c) => walk(self, &c, &mut 0, &mut visit),
            None => Ok(0),
        }
    }

    fn get(&self, p: &Pin, k: &str) -> Result<Option<String>> {
        if !valid_key(k) {
            return Err("invalid btree key".into());
        }
        let mut next = self.root(p)?;
        while let Some(c) = next {
            if k < c.min.as_str() || k > c.max.as_str() {
                return Ok(None);
            }
            match self.read(&c)? {
                Node::Leaf { mut rows } => return Ok(rows.remove(k)),
                Node::Branch { children } => {
                    next = Some(children[Self::slot(&children, k)].clone())
                }
            }
        }
        Ok(None)
    }
    fn visit(&self, c: &Child, q: &mut RangeRead<'_>) -> Result<()> {
        if q.rows.len() > q.limit
            || q.lo.is_some_and(|l| c.max.as_str() < l)
            || q.hi.is_some_and(|h| c.min.as_str() >= h)
            || q.after.is_some_and(|a| c.max.as_str() <= a)
        {
            return Ok(());
        }
        q.nodes += 1;
        if q.nodes > RANGE_NODES {
            return Err("btree range node quota".into());
        }
        match self.read(c)? {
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
            Node::Branch { children } => {
                for c in children {
                    self.visit(&c, q)?;
                    if q.rows.len() > q.limit {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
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
            return Err("invalid btree range".into());
        }
        if let Some(c) = cursor {
            if &c.pin != p
                || c.lower.as_deref() != lo
                || c.upper.as_deref() != hi
                || !valid_key(&c.after)
                || lo.is_some_and(|l| c.after.as_str() < l)
                || hi.is_some_and(|h| c.after.as_str() >= h)
            {
                return Err("stale or invalid btree cursor".into());
            }
        }
        let mut q = RangeRead {
            lo,
            hi,
            after: cursor.map(|c| c.after.as_str()),
            limit,
            rows: vec![],
            nodes: 0,
        };
        if let Some(root) = self.root(p)? {
            self.visit(&root, &mut q)?;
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
    fn scan(&self, c: &Child, nodes: &mut usize) -> Result<usize> {
        *nodes += 1;
        if *nodes > MAX_NODES {
            return Err("btree verification node quota".into());
        }
        match self.read(c)? {
            Node::Leaf { rows } => Ok(rows.len()),
            Node::Branch { children } => {
                let mut n = 0usize;
                for child in children {
                    n = n
                        .checked_add(self.scan(&child, nodes)?)
                        .ok_or("btree verify count overflow")?;
                }
                if n != c.count {
                    return Err("btree count mismatch".into());
                }
                Ok(n)
            }
        }
    }
    fn verify_all(&self, p: &Pin) -> Result<usize> {
        match self.root(p)? {
            Some(c) => self.scan(&c, &mut 0),
            None => Ok(0),
        }
    }
}
impl WitnessStore for BTreeStore {
    fn id(&self) -> [u8; 16] {
        self.objects.store
    }
    fn prefix(&self) -> &str {
        "pg4-"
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
    fn verify_shadow(&self, before: &Pin, after: &Pin, phase: &str) -> Result<()> {
        self.shadow_sample(before, after, phase)
    }
}
impl WitnessedPages<BTreeStore> {
    #[cfg(test)]
    fn range4(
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
#[cfg(test)]
pub(super) fn witness_probe(root: &Path, id: [u8; 16], binding: Binding) -> Result<()> {
    let s = WitnessedPages::open(BTreeStore::open(root, id, &[64; 32])?, binding)?;
    let p0 = s.enroll()?;
    let p1 = s.transact(
        &p0,
        (0..8)
            .map(|i| Mutation::Put(format!("bt/{i}"), "v".repeat(65536)))
            .collect(),
    )?;
    assert!(s.store.root(&p1)?.unwrap().height > 0);
    let page = s.range4(None, None, 3, None)?;
    assert_eq!(page.rows.len(), 3);
    let pending = s.prepare(
        &p1,
        vec![
            Mutation::Delete("bt/0".into()),
            Mutation::Put("bt/1".into(), "updated".into()),
        ],
    )?;
    assert!(s.range4(None, None, 3, page.next.as_ref()).is_err());
    let p2 = s.resolve(&pending, true)?;
    assert_eq!(s.store.verify_all(&p2)?, 7);
    assert!(s.range4(None, None, 3, page.next.as_ref()).is_err());
    assert_eq!(s.get("bt/1")?.as_deref(), Some("updated"));
    assert_eq!(s.get("bt/0")?, None);
    // Shadow mode records timings for the exact signed prepare/commit tuple,
    // but still requires strict full verification on both paths.
    let pending = s.prepare_mode(
        &p2,
        vec![Mutation::Put("bt/1".into(), "updated".into())],
        true,
    )?;
    assert!(s.current().is_err());
    assert!(
        s.prepare_mode(&p2, vec![Mutation::Put("bt/1".into(), "bad".into())], true)
            .is_err()
    );
    let candidate = WitnessedPages::<BTreeStore>::pin(&pending.pending.as_ref().unwrap().after)?;
    let root = s
        .store
        .root(&candidate)?
        .ok_or("shadow candidate missing")?;
    let Node::Branch { children } = s.store.read(&root)? else {
        return Err("shadow expected branch".into());
    };
    let unaffected = children.last().ok_or("shadow missing child")?;
    let file = s.store.objects.object(&unaffected.page.digest)?;
    let original = fs::read(&file).map_err(|_| "shadow fixture read")?;
    fs::remove_file(&file).map_err(|_| "shadow fixture remove")?;
    assert!(s.resolve_mode(&pending, true, true).is_err());
    assert!(s.current().is_err());
    fs::write(&file, original).map_err(|_| "shadow fixture restore")?;
    let p3 = s.resolve_mode(&pending, true, true)?;
    assert!(s.resolve_mode(&pending, true, true).is_err());
    assert_eq!(s.store.verify_all(&p3)?, 7);
    let abort = s.prepare_mode(
        &p3,
        vec![Mutation::Put("bt/1".into(), "discard".into())],
        true,
    )?;
    assert_eq!(s.resolve_mode(&abort, false, true)?, p3);
    assert_eq!(s.get("bt/1")?.as_deref(), Some("updated"));
    page_verified_cache::rolling_probe(&s)?;
    println!("D0S_WITNESS_SHADOW_SIGNED_PREPARE_COMMIT_ABORT_PASS");
    println!("D0S_BTREE_WITNESS_SPLIT_STALE_CURSOR_PASS");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering::Relaxed;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("un0-btree-{:016x}", rand::random::<u64>()));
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
    fn monotonic_8192_local_split_range_and_delete() {
        let f = Fixture::new();
        let s = BTreeStore::open(&f.0, [91; 16], &[92; 32]).unwrap();
        let mut p = s.genesis().unwrap();
        let mut max_height = 0;
        let mut old = None;
        for batch in 0..128 {
            if batch == 64 {
                old = Some(p.clone());
            }
            p = s
                .stage(
                    &p,
                    (batch * 64..(batch + 1) * 64)
                        .map(|i| Mutation::Put(format!("seq/{i:05}"), i.to_string()))
                        .collect(),
                )
                .unwrap();
            max_height = max_height.max(s.root(&p).unwrap().unwrap().height);
        }
        assert_eq!(s.verify_all(&p).unwrap(), 8192);
        assert!(max_height <= 3);
        let old = old.unwrap();
        assert_eq!(s.verify_all(&old).unwrap(), 4096);
        assert_eq!(s.get(&old, "seq/07000").unwrap(), None);
        let root = s.root(&p).unwrap().unwrap();
        let Node::Branch { children: before } = s.read(&root).unwrap() else {
            panic!("expected branch")
        };
        s.objects.objects_read.store(0, Relaxed);
        let next = s
            .stage(
                &p,
                vec![Mutation::Put("seq/07000".into(), "updated".into())],
            )
            .unwrap();
        let update_reads = s.objects.objects_read.swap(0, Relaxed);
        let new = s.root(&next).unwrap().unwrap();
        let Node::Branch { children: after } = s.read(&new).unwrap() else {
            panic!("expected branch")
        };
        assert_eq!(before.len(), after.len());
        assert_eq!(before.iter().zip(&after).filter(|(a, b)| a != b).count(), 1);
        assert!(update_reads <= 2 * max_height as usize + 4);
        assert_eq!(s.get(&p, "seq/07000").unwrap().as_deref(), Some("7000"));
        assert_eq!(
            s.get(&next, "seq/07000").unwrap().as_deref(),
            Some("updated")
        );
        let mut cur = None;
        let mut got = Vec::new();
        loop {
            let page = s
                .range(
                    &next,
                    Some("seq/06900"),
                    Some("seq/07150"),
                    37,
                    cur.as_ref(),
                )
                .unwrap();
            got.extend(page.rows);
            cur = page.next;
            if cur.is_none() {
                break;
            }
        }
        assert_eq!(got.len(), 250);
        assert_eq!(
            got.iter().map(|(k, _)| k.clone()).collect::<Vec<_>>(),
            (6900..7150)
                .map(|i| format!("seq/{i:05}"))
                .collect::<Vec<_>>()
        );
        assert!(
            s.stage(
                &next,
                vec![
                    Mutation::Put("seq/00000".into(), "bad".into()),
                    Mutation::Delete("seq/missing".into())
                ]
            )
            .is_err()
        );
        assert_eq!(s.get(&next, "seq/00000").unwrap().as_deref(), Some("0"));
        let mut deleted = next.clone();
        for batch in 0..128 {
            deleted = s
                .stage(
                    &deleted,
                    (batch * 64..(batch + 1) * 64)
                        .map(|i| Mutation::Delete(format!("seq/{i:05}")))
                        .collect(),
                )
                .unwrap();
        }
        assert_eq!(s.verify_all(&deleted).unwrap(), 0);
        assert_eq!(s.verify_all(&next).unwrap(), 8192);
        drop(s);
        let s = BTreeStore::open(&f.0, [91; 16], &[92; 32]).unwrap();
        assert_eq!(
            s.get(&next, "seq/07000").unwrap().as_deref(),
            Some("updated")
        );
        assert_eq!(s.verify_all(&deleted).unwrap(), 0);
        println!(
            "D0S_BTREE_8192_LOCAL_SPLIT_PASS height={max_height} update_objects_read={update_reads}"
        );
    }
    #[test]
    fn byte_split_authenticated_bounds_count_and_tamper() {
        let f = Fixture::new();
        let s = BTreeStore::open(&f.0, [93; 16], &[94; 32]).unwrap();
        let p0 = s.genesis().unwrap();
        let p1 = s
            .stage(
                &p0,
                (0..8)
                    .map(|i| Mutation::Put(format!("large/{i}"), "x".repeat(65536)))
                    .collect(),
            )
            .unwrap();
        let root = s.root(&p1).unwrap().unwrap();
        let Node::Branch { children } = s.read(&root).unwrap() else {
            panic!("expected byte split")
        };
        assert!(children.len() > 1);
        let mut bad = children[0].clone();
        bad.count += 1;
        assert!(s.read(&bad).is_err());
        bad = children[0].clone();
        bad.max = "large/z".into();
        assert!(s.read(&bad).is_err());
        assert_eq!(s.verify_all(&p1).unwrap(), 8);
        let p2 = s
            .stage(
                &p1,
                (0..7)
                    .map(|i| Mutation::Delete(format!("large/{i}")))
                    .collect(),
            )
            .unwrap();
        assert_eq!(s.root(&p2).unwrap().unwrap().height, 0);
        assert_eq!(s.verify_all(&p2).unwrap(), 1);
        let wrong = BTreeStore::open(&f.0, [93; 16], &[95; 32]).unwrap();
        assert!(wrong.verify_all(&p1).is_err());
        let path = s.objects.object(&children[0].page.digest).unwrap();
        let mut raw = fs::read(&path).unwrap();
        raw[HEAD] ^= 1;
        fs::write(path, raw).unwrap();
        assert!(s.verify_all(&p1).is_err());
        assert_eq!(s.verify_all(&p2).unwrap(), 1);
        println!("D0S_BTREE_BYTE_SPLIT_ROOT_COLLAPSE_TAMPER_PASS");
    }
}

#[path = "page_delta.rs"]
mod page_delta;

#[cfg(feature = "d0s-v4-lab")]
pub(crate) use page_indexed::runtime_check;

#[cfg(feature = "d0s-v4-lab")]
pub(crate) use page_indexed::RuntimeBackend;
#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) use page_indexed::signed_import_set_probe;
#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) use page_indexed::reverse_archive_probe;

#[cfg(all(test,feature="d0s-v4-lab"))]
pub(crate) use page_indexed::multi_runtime_probe;

#[cfg(test)]
pub(crate) use page_indexed::tenant_tx_probe;

#[cfg(feature="d0s-v4-lab")]
pub(crate) use page_indexed::TenantRuntime;
