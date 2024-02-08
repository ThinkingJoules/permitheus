use std::{fmt::Debug, hash::Hash};

//rexport rustc_hash
pub use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourcePath(String);
impl ResourcePath {
    // Splits the resource path into segments for hierarchical traversal
    pub fn segments(&self) -> Vec<&str> {
        self.0.split('/').filter(|s| !s.is_empty()).collect()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Permission{
    Read,
    Write,
    Execute,
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Permissions{
    read: bool,
    write:bool,
    execute:bool,
}
impl Permissions {
    pub fn new(read: bool, write: bool, execute: bool) -> Self { Self { read, write, execute } }
    pub fn read(&self) -> bool { self.read }
    pub fn write(&self) -> bool { self.write }
    pub fn execute(&self) -> bool { self.execute }
    pub fn is_lte(&self, other: &Self) -> bool {
        self.read <= other.read && self.write <= other.write && self.execute <= other.execute
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionMode {
    Allow,
    Deny,
}
pub enum Scope{
    User,
    Group,
    Public,
}
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum ExtantEntity<U,G>{
    User(U),
    Group(G),
}
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Entity<U,G>{
    Extant(ExtantEntity<U,G>),
    Public,
}

///This is probably what is persisted
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FullPermissionEntry<U,G> {
    permission: PermissionEntry,
    path: ResourcePath,
    grantor: U,
    grantor_as_group: Option<G>,
    grantee: Entity<U,G>,
}
impl<U, G> FullPermissionEntry<U, G> {
    pub fn permissions(&self) -> &Permissions {
        &self.permission.permission
    }
    pub fn expiration(&self) -> &Option<std::time::Duration> {
        &self.permission.expiration
    }
    pub fn shareable(&self) -> &Option<Permissions> {
        &self.permission.shareable
    }
}
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PermissionEntry {
    mode: PermissionMode,
    permission: Permissions,
    /// None means no expiration, Duration is since unix epoch.
    expiration: Option<std::time::Duration>,
    /// None means no sharing allowed, Some means sharing with only these permissions
    shareable: Option<Permissions>,
}
impl PermissionEntry {
    pub fn new(mode: PermissionMode, permission: Permissions, expiration: Option<std::time::Duration>, shareable: Option<Permissions>) -> Self {
        Self { mode, permission, expiration, shareable }
    }
    pub fn read(&self) -> bool { self.permission.read() }
    pub fn write(&self) -> bool { self.permission.write() }
    pub fn execute(&self) -> bool { self.permission.execute() }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GrantedPermissionEntry <U,G> {
    permission: PermissionEntry,
    grantor: U,
    as_group: Option<G>
}

impl<U, G> GrantedPermissionEntry<U, G> {
    pub fn permissions(&self) -> &Permissions {
        &self.permission.permission
    }
    pub fn expiration(&self) -> &Option<std::time::Duration> {
        &self.permission.expiration
    }
    pub fn shareable(&self) -> &Option<Permissions> {
        &self.permission.shareable
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserGrant<U>{
    grantor: U,
    shareable: Option<Permissions>,
}

pub trait GenericMap<K, V> {
    fn new() -> Self;
    fn get(&self, key: &K) -> Option<&V>;
    fn set(&mut self, key: K, value: V) -> Option<V>;
}
//impl for std
impl<K:Hash+Eq, V:Clone> GenericMap<K, V> for std::collections::HashMap<K, V> {
    fn new() -> Self {
        std::collections::HashMap::new()
    }
    fn get(&self, key: &K) -> Option<&V> {
        std::collections::HashMap::get(self, key)
    }
    fn set(&mut self, key: K, value: V) -> Option<V> {
        std::collections::HashMap::insert(self, key, value)
    }
}

pub struct PermissionsManager<U,G>
where
    U: Hash + Eq,
    G: Hash + Eq,
{
    user_permissions: FxHashMap<ResourcePath,FxHashMap<U,FullPermissionEntry<U,G>>>,
    group_permissions: FxHashMap<ResourcePath,FxHashMap<G,FullPermissionEntry<U,G>>>,
    public_permissions: FxHashMap<ResourcePath,FullPermissionEntry<U,G>>,
    grantor_list: FxHashMap<(Entity<U,G>,ResourcePath),(U,Option<G>,Option<Permissions>)>,
    groups_by_user: FxHashMap<U,FxHashSet<G>>,
}

impl<U, G> PermissionsManager<U, G>
where
    U: Hash + Eq + Clone,
    G: Hash + Eq + Clone + Debug,
{
    pub fn new(data: Vec<FullPermissionEntry<U,G>>,groups:Vec<(G,Vec<U>)>) -> Self {
        let mut user_permissions = FxHashMap::default();
        let mut group_permissions = FxHashMap::default();
        let mut public_permissions = FxHashMap::default();
        let mut grantor_list = FxHashMap::default();
        let mut groups_by_user = FxHashMap::default();
        for entry in data {
            let cp = entry.clone();
            match entry.grantee.clone() {
                Entity::Extant(ExtantEntity::User(user)) => {
                    user_permissions
                        .entry(entry.path.clone())
                        .or_insert_with(FxHashMap::default)
                        .insert(user.clone(), entry);
                }
                Entity::Extant(ExtantEntity::Group(group)) => {
                    group_permissions
                        .entry(entry.path.clone())
                        .or_insert_with(FxHashMap::default)
                        .insert(group.clone(), entry);
                }
                Entity::Public => {
                    public_permissions.insert(entry.path.clone(), entry);
                }
            }
            grantor_list.insert((cp.grantee, cp.path), (cp.grantor, cp.grantor_as_group, cp.permission.shareable));
        }
        for (group, users) in groups {
            for user in users {
                groups_by_user
                    .entry(user)
                    .or_insert_with(FxHashSet::default)
                    .insert(group.clone());
            }
        }
        Self {
            user_permissions,
            group_permissions,
            public_permissions,
            grantor_list,
            groups_by_user,
        }
    }
    pub fn get_resource_permissions(&self, resource: &ResourcePath, user_id: Option<&U>, specific_group:Option<&G>, request: &Permission) -> Option<(ResourcePath,FullPermissionEntry<U,G>)> {
        let segments = resource.segments();
        for depth in (0..segments.len()).rev() {
            let current_path = ResourcePath(segments[..=depth].join("/"));
            if let Some(user_id) = user_id {
                // Check user-specific permissions
                if let Some(user_perms) = self.user_permissions.get(&current_path) {
                    if let Some(entry) = user_perms.get(user_id) {
                        if has_permission(entry.permissions(), request) && not_expired(entry.expiration()) {
                            return Some((current_path,entry.clone()));
                        }
                    }
                }

                // Check group permissions
                if let Some(group_perms) = self.group_permissions.get(&current_path) {
                    if let Some(group) = specific_group {
                        if let Some(entry) = group_perms.get(group) {
                            if has_permission(&entry.permissions(), request) && not_expired(&entry.expiration()) {
                                return Some((current_path,entry.clone()));
                            }
                        }
                    }else{
                        for group in self.groups_by_user.get(user_id).unwrap_or(&FxHashSet::default()) {
                            if let Some(entry) = group_perms.get(group) {
                                if has_permission(&entry.permissions(), request) && not_expired(&entry.expiration()) {
                                    return Some((current_path,entry.clone()));
                                }
                            }
                        }
                    }
                }
            }

            // Check public permissions
            if let Some(public_entry) = self.public_permissions.get(&current_path) {
                if has_permission(&public_entry.permissions(), request) && not_expired(&public_entry.expiration()) {
                    return Some((current_path,public_entry.clone()));
                }
            }
        }

        None // No explicit ALLOW or DENY found
    }
    pub fn check_permissions(&self, resource: &ResourcePath, user_id: Option<&U>, request: &Permission) -> Option<bool> {
        if let Some((_,entry)) = self.get_resource_permissions(resource, user_id, None,request) {
            match entry.permission.mode {
                PermissionMode::Allow => return Some(true),
                PermissionMode::Deny => return Some(false),
            }
        }

        None
    }
    //write lots of tests to make sure this does what I think
    ///Returns the grantors of the permission, starting from the closest to the target resource and moving up the hierarchy.
    pub fn find_grantors(&self, resource: &ResourcePath, grantee: &Entity<U,G>,permission:&Permission) -> Vec<(U,Option<G>,Option<Permissions>)> {
        let mut grantors = Vec::new();
        let mut to_visit = Some((grantee.clone(), resource.clone()));

        while let Some(grantee) = to_visit.take() {
            if let Some(grantor) = self.grantor_list.get(&grantee) {
                grantors.push(grantor.clone());
                let (grantee, path) = grantee;
                let (grantor,as_group, _) = grantor;
                //if grantor == grantee break, super user
                if let Entity::Extant(ExtantEntity::User(grantee)) = grantee {
                    if grantor == &grantee {
                        break;
                    }
                }

                if let Some((path,x)) = self.get_resource_permissions(&path, Some(grantor), as_group.as_ref(), permission) {
                    to_visit = Some((x.grantee.clone(), path));
                }
            }
        }

        grantors
    }
    pub fn add_permission(&mut self,author:&U, as_group: Option<&G>, resource: &ResourcePath, entry:PermissionEntry, grantee: &Entity<U,G> ) -> Result<(),()> {
        let request = match entry.write() || entry.execute() {
            true => Permission::Write,
            false => Permission::Read,
        };
        //find the Entry for the author and this resource.
        let author_entry = self.get_resource_permissions(resource, Some(author), as_group, &request);
        //use the grantee in the return to gather the grantors
        if let Some((path,entry)) = author_entry {
            match entry.grantee{
                Entity::Extant(ExtantEntity::User(_)) => {
                    //if this is not the author we need to see if the author is among the grantors.
                    let grantors = self.find_grantors(&path, grantee, &request);
                    //if the author is among the grantors we need to find the first one and use those shareable permissions to check against the entry given.
                    let grantor = grantors.into_iter().find(|(g,_,_)| g == author);
                    if let Some((_,_,shareable)) = grantor {
                        if let Some(shareable) = shareable {
                            if entry.permission.shareable > Some(shareable) {
                                return Err(());
                            }
                        }
                    }else{
                        return Err(());
                    }
                },
                Entity::Extant(ExtantEntity::Group(_)) => {
                    //just look at the entry and see if the requested permissions match the shareable permissions.
                    if let Some(shareable) = entry.permission.shareable {
                        if entry.permission.shareable > Some(shareable) {
                            return Err(());
                        }
                    }
                },
                Entity::Public => return Err(()),//there is no point to setting permissions on public resources.
            }
        }
        Ok(())
    }
}

// Helper function to check if a permission entry has not expired
fn not_expired(expiration: &Option<std::time::Duration>) -> bool {
    match expiration {
        Some(expiry_date) => now() < *expiry_date,
        None => true, // No expiration means it's not expired
    }
}
// Helper function to check a single permission entry against the requested permission
fn has_permission(permission: &Permissions, request: &Permission) -> bool {
    match request {
        Permission::Read => permission.read(),
        Permission::Write => permission.write(),
        Permission::Execute => permission.execute(),
    }
}

fn now() -> std::time::Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("SystemTime before UNIX EPOCH!")
}