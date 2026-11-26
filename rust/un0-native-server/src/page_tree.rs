//! Test-only authenticated binary radix tree. V2 objects are distinct from V1.
use super::*;
const MAGIC: &[u8; 8] = b"D0STRE02";
const FORMAT: &str = "D0S_PAGE_TREE_MANIFEST_V2";
const HEAD: usize = 49; // magic + store + generation + depth + prefix + nonce
const MAX_DEPTH: u8 = 32;
const MAX_NODES: usize = 131071;
const MAX_ROWS: usize = 1_000_000;

#[derive(Clone, Copy)]
struct PathBits {
    depth: u8,
    prefix: u32,
}
impl PathBits {
    fn root() -> Self {
        Self {
            depth: 0,
            prefix: 0,
        }
    }
    fn child(self, right: bool) -> Result<Self> {
        if self.depth >= MAX_DEPTH {
            return Err("tree depth quota".into());
        }
        Ok(Self {
            depth: self.depth + 1,
            prefix: self.prefix | ((right as u32) << (31 - self.depth)),
        })
    }
    fn matches(self, k: &str) -> bool {
        self.depth == 0 || key_bits(k) >> (32 - self.depth) == self.prefix >> (32 - self.depth)
    }
    fn side(self, k: &str) -> bool {
        key_bits(k) & (1u32 << (31 - self.depth)) != 0
    }
}
fn key_bits(k: &str) -> u32 {
    u32::from_be_bytes(Sha256::digest(k.as_bytes())[..4].try_into().unwrap())
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TreeManifest {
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
        left: Option<PageRef>,
        right: Option<PageRef>,
    },
}
fn ref_valid(r: &PageRef, generation: u64) -> bool {
    r.generation > 0 && r.generation <= generation && valid_hash(&r.digest)
}
fn optional_valid(r: &Option<PageRef>, generation: u64) -> bool {
    r.as_ref().is_none_or(|r| ref_valid(r, generation))
}

pub(super) struct TreeStore {
    objects: PageStore,
    key: Zeroizing<[u8; 32]>,
}
impl TreeStore {
    pub(super) fn open(root: &Path, store: [u8; 16], master: &[u8; 32]) -> Result<Self> {
        let objects = PageStore::open(root, store, master)?;
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&store), master)
            .expand(b"D0S/pages/tree/v2/aes256gcm", &mut *key)
            .map_err(|_| "tree key")?;
        Ok(Self { objects, key })
    }
    fn manifest(&self, p: &Pin) -> Result<TreeManifest> {
        let bytes = self.objects.read_object(&p.digest, MANIFEST_LIMIT)?;
        let m: TreeManifest = serde_json::from_slice(&bytes).map_err(|_| "tree manifest decode")?;
        if serde_json::to_vec(&m).map_err(|_| "tree manifest encode")? != bytes
            || m.format != FORMAT
            || m.store != hex::encode(self.objects.store)
            || m.generation != p.generation
            || (m.generation == 0 && (m.previous.is_some() || m.root.is_some()))
            || (m.generation > 0 && !m.previous.as_deref().is_some_and(valid_hash))
            || !optional_valid(&m.root, m.generation)
        {
            return Err("invalid tree manifest".into());
        }
        Ok(m)
    }
    fn stage_manifest(&self, m: &TreeManifest) -> Result<Pin> {
        Ok(Pin {
            generation: m.generation,
            digest: self.objects.stage_object(
                &serde_json::to_vec(m).map_err(|_| "tree manifest encode")?,
                MANIFEST_LIMIT,
            )?,
        })
    }
    pub(super) fn genesis(&self) -> Result<Pin> {
        self.stage_manifest(&TreeManifest {
            format: FORMAT.into(),
            store: hex::encode(self.objects.store),
            generation: 0,
            previous: None,
            root: None,
        })
    }
    fn read_node(&self, path: PathBits, r: &PageRef) -> Result<Node> {
        let bytes = self
            .objects
            .read_object(&r.digest, PAGE_LIMIT + HEAD + 16)?;
        if bytes.len() <= HEAD + 16
            || &bytes[..8] != MAGIC
            || bytes[8..24] != self.objects.store
            || bytes[24..32] != r.generation.to_le_bytes()
            || bytes[32] != path.depth
            || bytes[33..37] != path.prefix.to_be_bytes()
        {
            return Err("tree node identity mismatch".into());
        }
        let mut plain = Zeroizing::new(bytes[HEAD..bytes.len() - 16].to_vec());
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| "tree key")?;
        cipher
            .decrypt_in_place_detached(
                Nonce::from_slice(&bytes[37..49]),
                &bytes[..HEAD],
                &mut *plain,
                aes_gcm::Tag::from_slice(&bytes[bytes.len() - 16..]),
            )
            .map_err(|_| "tree node authentication")?;
        let node: Node = serde_json::from_slice(&plain).map_err(|_| "tree node decode")?;
        let canonical = Zeroizing::new(serde_json::to_vec(&node).map_err(|_| "tree node encode")?);
        if canonical.as_slice() != plain.as_slice() {
            return Err("noncanonical tree node".into());
        }
        match &node {
            Node::Leaf { rows }
                if rows.is_empty()
                    || rows
                        .iter()
                        .any(|(k, v)| !valid_key(k) || !valid_value(v) || !path.matches(k)) =>
            {
                return Err("invalid tree leaf".into());
            }
            Node::Branch { left, right }
                if path.depth >= MAX_DEPTH
                    || (left.is_none() && right.is_none())
                    || !optional_valid(left, r.generation)
                    || !optional_valid(right, r.generation) =>
            {
                return Err("invalid tree branch".into());
            }
            _ => (),
        }
        Ok(node)
    }
    fn stage_node(&self, path: PathBits, generation: u64, node: &Node) -> Result<PageRef> {
        let mut payload = Zeroizing::new(serde_json::to_vec(node).map_err(|_| "tree node encode")?);
        if payload.len() > PAGE_LIMIT {
            return Err("tree node quota".into());
        }
        let mut bytes = Vec::with_capacity(HEAD + payload.len() + 16);
        bytes.extend_from_slice(MAGIC);
        bytes.extend_from_slice(&self.objects.store);
        bytes.extend_from_slice(&generation.to_le_bytes());
        bytes.push(path.depth);
        bytes.extend_from_slice(&path.prefix.to_be_bytes());
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        bytes.extend_from_slice(&nonce);
        let cipher = Aes256Gcm::new_from_slice(&*self.key).map_err(|_| "tree key")?;
        let tag = cipher
            .encrypt_in_place_detached(Nonce::from_slice(&nonce), &bytes, &mut *payload)
            .map_err(|_| "tree encrypt")?;
        bytes.extend_from_slice(&payload);
        bytes.extend_from_slice(&tag);
        Ok(PageRef {
            digest: self.objects.stage_object(&bytes, PAGE_LIMIT + HEAD + 16)?,
            generation,
        })
    }
    fn build(&self, path: PathBits, generation: u64, rows: Rows) -> Result<Option<PageRef>> {
        if rows.is_empty() {
            return Ok(None);
        }
        let leaf = Node::Leaf { rows };
        let size = Zeroizing::new(serde_json::to_vec(&leaf).map_err(|_| "tree leaf encode")?).len();
        if size <= PAGE_LIMIT {
            return Ok(Some(self.stage_node(path, generation, &leaf)?));
        }
        if path.depth >= MAX_DEPTH {
            return Err("tree split depth exhausted".into());
        }
        let Node::Leaf { rows } = leaf else {
            unreachable!()
        };
        if rows.len() == 1 {
            return Err("single record exceeds page quota".into());
        }
        let (left, right): (Rows, Rows) = rows.into_iter().partition(|(k, _)| !path.side(k));
        let left = self.build(path.child(false)?, generation, left)?;
        let right = self.build(path.child(true)?, generation, right)?;
        Ok(Some(self.stage_node(
            path,
            generation,
            &Node::Branch { left, right },
        )?))
    }
    fn apply(
        &self,
        path: PathBits,
        generation: u64,
        old: Option<PageRef>,
        changes: Vec<Mutation>,
    ) -> Result<Option<PageRef>> {
        if changes.is_empty() {
            return Ok(old);
        }
        let node = old.as_ref().map(|r| self.read_node(path, r)).transpose()?;
        match node {
            Some(Node::Branch { left, right }) => {
                let (l, r): (Vec<_>, Vec<_>) = changes
                    .into_iter()
                    .partition(|c| !path.side(mutation_key(c)));
                let left = self.apply(path.child(false)?, generation, left, l)?;
                let right = self.apply(path.child(true)?, generation, right, r)?;
                if left.is_none() && right.is_none() {
                    Ok(None)
                } else {
                    Ok(Some(self.stage_node(
                        path,
                        generation,
                        &Node::Branch { left, right },
                    )?))
                }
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
                                return Err("missing tree delete key".into());
                            }
                        }
                    }
                }
                self.build(path, generation, rows)
            }
        }
    }
    pub(super) fn stage(&self, p: &Pin, changes: Vec<Mutation>) -> Result<Pin> {
        if changes.is_empty() || changes.len() > 64 {
            return Err("tree mutation quota".into());
        }
        let mut keys = BTreeSet::new();
        for c in &changes {
            let k = mutation_key(c);
            if !valid_key(k) || !keys.insert(k) || matches!(c,Mutation::Put(_,v) if !valid_value(v))
            {
                return Err("invalid tree mutation".into());
            }
        }
        let mut m = self.manifest(p)?;
        let generation = m
            .generation
            .checked_add(1)
            .ok_or("tree generation overflow")?;
        m.root = self.apply(PathBits::root(), generation, m.root, changes)?;
        m.generation = generation;
        m.previous = Some(p.digest.clone());
        self.stage_manifest(&m)
    }
    pub(super) fn get(&self, p: &Pin, k: &str) -> Result<Option<String>> {
        if !valid_key(k) {
            return Err("invalid tree key".into());
        }
        let mut next = self.manifest(p)?.root;
        let mut path = PathBits::root();
        while let Some(r) = next {
            match self.read_node(path, &r)? {
                Node::Leaf { mut rows } => return Ok(rows.remove(k)),
                Node::Branch { left, right } => {
                    let side = path.side(k);
                    path = path.child(side)?;
                    next = if side { right } else { left };
                }
            }
        }
        Ok(None)
    }
    fn scan(&self, path: PathBits, r: &PageRef, nodes: &mut usize, rows: &mut usize) -> Result<()> {
        *nodes += 1;
        if *nodes > MAX_NODES {
            return Err("tree node count quota".into());
        }
        match self.read_node(path, r)? {
            Node::Leaf { rows: leaf } => {
                *rows += leaf.len();
                if *rows > MAX_ROWS {
                    return Err("tree row count quota".into());
                }
            }
            Node::Branch { left, right } => {
                if let Some(l) = left {
                    self.scan(path.child(false)?, &l, nodes, rows)?;
                }
                if let Some(r) = right {
                    self.scan(path.child(true)?, &r, nodes, rows)?;
                }
            }
        }
        Ok(())
    }
    pub(super) fn verify_all(&self, p: &Pin) -> Result<usize> {
        let m = self.manifest(p)?;
        let mut nodes = 0;
        let mut rows = 0;
        if let Some(r) = m.root {
            self.scan(PathBits::root(), &r, &mut nodes, &mut rows)?;
        }
        Ok(rows)
    }
}
fn mutation_key(c: &Mutation) -> &str {
    match c {
        Mutation::Put(k, _) | Mutation::Delete(k) => k,
    }
}

impl super::WitnessStore for TreeStore {
    fn id(&self) -> [u8; 16] {
        self.objects.store
    }
    fn prefix(&self) -> &str {
        "pg2-"
    }
    fn genesis(&self) -> Result<Pin> {
        TreeStore::genesis(self)
    }
    fn previous(&self, p: &Pin) -> Result<Option<String>> {
        Ok(self.manifest(p)?.previous)
    }
    fn stage(&self, p: &Pin, c: Vec<Mutation>) -> Result<Pin> {
        TreeStore::stage(self, p, c)
    }
    fn get(&self, p: &Pin, k: &str) -> Result<Option<String>> {
        TreeStore::get(self, p, k)
    }
    fn verify_all(&self, p: &Pin) -> Result<usize> {
        TreeStore::verify_all(self, p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering::Relaxed;
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!("un0-tree-{:016x}", rand::random::<u64>()));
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
    fn recursive_split_cow_and_path_binding() {
        let f = Fixture::new();
        let s = TreeStore::open(&f.0, [71; 16], &[72; 32]).unwrap();
        let p0 = s.genesis().unwrap();
        // Force common first four hash bits; 6 large values cannot fit one leaf.
        let keys = (0..100000)
            .map(|i| format!("collision/{i}"))
            .filter(|k| key_bits(k) >> 28 == 0)
            .take(6)
            .collect::<Vec<_>>();
        let p1 = s
            .stage(
                &p0,
                keys.iter()
                    .map(|k| Mutation::Put(k.clone(), "x".repeat(65536)))
                    .collect(),
            )
            .unwrap();
        assert_eq!(s.verify_all(&p1).unwrap(), 6);
        for k in &keys {
            assert_eq!(s.get(&p1, k).unwrap().unwrap().len(), 65536);
        }
        let root = s.manifest(&p1).unwrap().root.unwrap();
        assert!(matches!(
            s.read_node(PathBits::root(), &root).unwrap(),
            Node::Branch {
                left: Some(_),
                right: None
            }
        ));
        assert!(
            s.read_node(PathBits::root().child(false).unwrap(), &root)
                .is_err()
        );
        let p2 = s
            .stage(
                &p1,
                vec![
                    Mutation::Put(keys[0].clone(), "new".into()),
                    Mutation::Put("other/key".into(), "other".into()),
                ],
            )
            .unwrap();
        assert_eq!(s.get(&p2, &keys[0]).unwrap().as_deref(), Some("new"));
        assert_eq!(s.get(&p1, &keys[0]).unwrap().unwrap().len(), 65536);
        assert!(
            s.stage(&p2, vec![Mutation::Delete("missing".into())])
                .is_err()
        );
        let p3 = s
            .stage(
                &p2,
                keys.iter()
                    .map(|k| Mutation::Delete(k.clone()))
                    .chain(std::iter::once(Mutation::Delete("other/key".into())))
                    .collect(),
            )
            .unwrap();
        assert_eq!(s.verify_all(&p3).unwrap(), 0);
        assert_eq!(s.verify_all(&p2).unwrap(), 7);
        let mut bytes = fs::read(s.objects.object(&root.digest).unwrap()).unwrap();
        bytes[HEAD] ^= 1;
        fs::write(s.objects.object(&root.digest).unwrap(), bytes).unwrap();
        assert!(s.get(&p1, &keys[0]).is_err());
        assert_eq!(s.get(&p2, &keys[0]).unwrap().as_deref(), Some("new"));
        println!("D0S_TREE_RECURSIVE_SPLIT_PATH_COW_PASS");
    }
    #[test]
    fn tree_4096_point_io_and_unchanged_subtree() {
        let f = Fixture::new();
        let s = TreeStore::open(&f.0, [73; 16], &[74; 32]).unwrap();
        let mut p = s.genesis().unwrap();
        for batch in 0..64 {
            p = s
                .stage(
                    &p,
                    (batch * 64..(batch + 1) * 64)
                        .map(|i| Mutation::Put(format!("items/{i:05}"), "v".repeat(512)))
                        .collect(),
                )
                .unwrap();
        }
        drop(s);
        let s = TreeStore::open(&f.0, [73; 16], &[74; 32]).unwrap();
        let k = "items/02048";
        assert_eq!(s.get(&p, k).unwrap().unwrap().len(), 512);
        let point_objects = s.objects.objects_read.swap(0, Relaxed);
        let point_bytes = s.objects.bytes_read.swap(0, Relaxed);
        assert_eq!(s.verify_all(&p).unwrap(), 4096);
        let full_objects = s.objects.objects_read.swap(0, Relaxed);
        let full_bytes = s.objects.bytes_read.swap(0, Relaxed);
        assert!(point_objects < full_objects && point_bytes < full_bytes / 4);
        let old = s.manifest(&p).unwrap().root.unwrap();
        let Node::Branch {
            left: ol,
            right: or,
        } = s.read_node(PathBits::root(), &old).unwrap()
        else {
            panic!("expected branch")
        };
        let next = s
            .stage(&p, vec![Mutation::Put(k.into(), "updated".into())])
            .unwrap();
        let new = s.manifest(&next).unwrap().root.unwrap();
        let Node::Branch {
            left: nl,
            right: nr,
        } = s.read_node(PathBits::root(), &new).unwrap()
        else {
            panic!("expected branch")
        };
        if PathBits::root().side(k) {
            assert_eq!(ol, nl);
            assert_ne!(or, nr);
        } else {
            assert_eq!(or, nr);
            assert_ne!(ol, nl);
        }
        assert_eq!(s.get(&next, k).unwrap().as_deref(), Some("updated"));
        assert_eq!(s.verify_all(&next).unwrap(), 4096);
        println!(
            "D0S_TREE_4096_IO point_objects={point_objects} point_bytes={point_bytes} full_objects={full_objects} full_bytes={full_bytes}"
        );
    }
}
