use std::{fmt::Debug, hash::Hash};

//rexport rustc_hash
pub use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourcePath(String);
impl ResourcePath {
    pub fn new(path: &str) -> Self {
        // Ensure the path is normalized
        let clean = path.trim().trim_start_matches('/').trim_end_matches('/').to_string();
        Self(clean)
    }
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
pub struct PermEntry<U:Clone,G:Clone> {
    permission: PermissionEntry,
    path: ResourcePath,
    grantor: U,
    grantor_as_group: Option<G>,
    grantee: Entity<U,G>,
}
impl<U:Clone,G:Clone> PermEntry<U, G> {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PermissionResult<U:Clone + Eq,G:Clone+ Eq>{
    Allowed,
    Denied,
    Conflict{conflicting_groups:Vec<PermEntry<U,G>>, found_entry_path:ResourcePath},
}

pub struct PermissionsManager<U,G>
where
    U: Hash + Eq + Clone,
    G: Hash + Eq + Clone,
{
    user_permissions: FxHashMap<ResourcePath,FxHashMap<U,PermEntry<U,G>>>,
    group_permissions: FxHashMap<ResourcePath,FxHashMap<G,PermEntry<U,G>>>,
    public_permissions: FxHashMap<ResourcePath,PermEntry<U,G>>,
    groups_by_user: FxHashMap<U,FxHashSet<G>>,
}

impl<U, G> PermissionsManager<U, G>
where
    U: Hash + Eq + Clone + Debug,
    G: Hash + Eq + Clone + Debug,
{
    pub fn new(data: Vec<PermEntry<U,G>>,groups:Vec<(G,Vec<U>)>) -> Self {
        let mut user_permissions = FxHashMap::default();
        let mut group_permissions = FxHashMap::default();
        let mut public_permissions = FxHashMap::default();
        let mut groups_by_user = FxHashMap::default();
        for entry in data {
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
            groups_by_user,
        }
    }
    pub fn is_public(&self, resource: &ResourcePath, request: &Permission) -> bool {
        if let Some(entry) = self.find_perm_public(resource,request) {
            entry.permission.mode == PermissionMode::Allow && has_permission(entry.permissions(), request)
        } else {
            false
        }
    }
    ///The main call to *find* the proper entry for a resource, not to check it.
    pub fn find_permissions(&self, resource: &ResourcePath, user_id: Option<&U>, specific_group:Option<&G>,request: &Permission) -> (Option<PermEntry<U,G>>,Option<Result<PermEntry<U,G>,Vec<PermEntry<U,G>>>>) {
        //start with public. The idea is if they were to log out they shouldn't gain access to this resource.
        let mut found = Vec::new();
        let mut result = (None,None);
        result.0 = self.find_perm_public(resource,request);
        //now we check a user's specific permissions, then user+group, then user in group.
        let mut found_ambiguous = None;
        if let Some(user_id) = user_id {
            if let Some(f) = self.find_perm_user(resource, user_id,request) {
                found.push(f);
            }
            if let Some(group) = specific_group {
                if let Some(f) = self.find_perm_user_and_group(resource, user_id, group,request) {
                    found.push(f);
                }
            }else{
                if let Some(f) = self.find_perms_user_in_group(resource, user_id) {
                    found_ambiguous = Some(f);
                }
            }
        }

        //we need to order all the vecs, but paths with the most segments last (so we can pop it off).
        found.sort_by(|a,b| b.path.segments().len().cmp(&a.path.segments().len()));
        let ambiguous_len = found_ambiguous.as_ref().map(|f|f.first().unwrap().path.segments().len()).unwrap_or(0);
        //now we just need whatever is longest to analyze.
        let exact = found.pop();
        match (exact,found_ambiguous) {
            (Some(entry),Some(ambiguous_entries)) => {
                if entry.path.segments().len() > ambiguous_len {
                    result.1 = Some(Ok(entry));
                }else{
                    result.1 = Some(Err(ambiguous_entries));
                }
            },
            (Some(entry),None) => {
                result.1 = Some(Ok(entry));
            },
            (None,Some(entries)) => {
                result.1 = Some(Err(entries));
            },
            (None,None) => (),
        }
        result
    }
    pub fn find_perm_user(&self, resource: &ResourcePath, user_id: &U,request: &Permission) -> Option<PermEntry<U,G>> {
        let segments = resource.segments();
        for depth in (0..segments.len()).rev() {
            let current_path = ResourcePath(segments[..=depth].join("/"));
            // Check user-specific permissions
            if let Some(user_perms) = self.user_permissions.get(&current_path) {
                if let Some(entry) = user_perms.get(user_id) {
                    if not_expired(entry.expiration()) {
                        //if this is a deny, but != request, then we need to keep looking.
                        if entry.permission.mode == PermissionMode::Deny && !has_permission(&entry.permissions(), request) {
                            continue;
                        }
                        return Some(entry.clone());
                    }
                }
            }
        }
        None
    }
    pub fn find_perm_user_and_group(&self, resource: &ResourcePath, user_id: &U, specific_group:&G,request: &Permission) -> Option<PermEntry<U,G>> {
        match self.groups_by_user
        .get(user_id)
        .and_then(|f|f.get(specific_group)){
            None => return None,
            Some(_) => (),
        }
        let segments = resource.segments();
        for depth in (0..segments.len()).rev() {
            let current_path = ResourcePath(segments[..=depth].join("/"));
            if let Some(group_perms) = self.group_permissions.get(&current_path) {
                if let Some(entry) = group_perms.get(specific_group) {
                    if not_expired(&entry.expiration()) {
                        if entry.permission.mode == PermissionMode::Deny && !has_permission(&entry.permissions(), request) {
                            continue;
                        }
                        return Some(entry.clone());
                    }
                }
            }
        }
        None
    }
    pub fn find_perm_public(&self, resource: &ResourcePath,request: &Permission) -> Option<PermEntry<U,G>> {
        let segments = resource.segments();
        for depth in (0..segments.len()).rev() {
            let current_path = ResourcePath(segments[..=depth].join("/"));
            // Check public permissions
            if let Some(public_entry) = self.public_permissions.get(&current_path) {
                if not_expired(&public_entry.expiration()) {
                    if public_entry.permission.mode == PermissionMode::Deny && !has_permission(&public_entry.permissions(), request) {
                        continue;
                    }
                    return Some(public_entry.clone());
                }
            }
        }

        None
    }
    pub fn find_perms_user_in_group(&self, resource: &ResourcePath, user: &U)->Option<Vec<PermEntry<U,G>>>{
        //this might be ambiguous or conflicting, we just need to gather info not make decisions.
        let segments = resource.segments();
        for depth in (0..segments.len()).rev() {
            let current_path = ResourcePath(segments[..=depth].join("/"));
            let found = self.get_group_permissions_by_user(&current_path, user);
            if !found.is_empty(){//we return the deepest path we find with group permissions.
                return Some(found);
            }
        }
        None
    }
    pub fn group_request_conflicts(permissions: &[PermEntry<U,G>], request: &Permission) -> bool {
        //first we see if there are conflicting modes present.
        let mut conflicting_modes = Vec::new();
        for entry in permissions {
            if has_permission(&entry.permission.permission, request) {
                conflicting_modes.push(entry.clone());
            }
        }
        conflicting_modes.iter().any(|x| x.permission.mode == PermissionMode::Deny) &&
        conflicting_modes.iter().any(|x| x.permission.mode == PermissionMode::Allow)
    }
    pub fn group_in_conflict(permissions: &[PermEntry<U,G>]) -> bool {
        permissions.iter().any(|x| x.permission.mode == PermissionMode::Deny) &&
        permissions.iter().any(|x| x.permission.mode == PermissionMode::Allow)
    }
    pub fn get_group_permissions_by_group(&self,current_path: &ResourcePath, group: &G) -> Option<PermEntry<U,G>> {
        if let Some(group_perms) = self.group_permissions.get(current_path) {
            if let Some(entry) = group_perms.get(group) {
                if not_expired(&entry.expiration()) {
                    return Some(entry.clone());
                }
            }
        }
        None
    }
    ///returns all groups that apply to this user and resource.
    pub fn get_group_permissions_by_user(&self, current_path: &ResourcePath, user_id: &U) -> Vec<PermEntry<U,G>> {
        let mut result = Vec::new();
        if let Some(group_perms) = self.group_permissions.get(current_path) {
            for group in self.groups_by_user.get(user_id).unwrap_or(&FxHashSet::default()) {
                if let Some(entry) = group_perms.get(group) {
                    if not_expired(&entry.expiration()) {
                        result.push(entry.clone());
                    }
                }
            }
        }
        result
    }
    // pub fn check_group_permissions(&self, current_path: &ResourcePath, specific_group: Option<&G>, user_id: &U) -> Option<Option<(ResourcePath, FullPermissionEntry<U, G>)>> {
    //     if let Some(group_perms) = self.group_permissions.get(current_path) {
    //         if let Some(group) = specific_group {
    //             if let Some(entry) = group_perms.get(group) {
    //                 if not_expired(&entry.expiration()) {
    //                     return Some(Some((*current_path,entry.clone())));
    //                 }
    //             }
    //         }else{
    //             for group in self.groups_by_user.get(user_id).unwrap_or(&FxHashSet::default()) {
    //                 if let Some(entry) = group_perms.get(group) {
    //                     if not_expired(&entry.expiration()) {
    //                         return Some(Some((*current_path,entry.clone())));
    //                     }
    //                 }
    //             }
    //         }
    //     }
    //     None
    // }
    pub fn check_permissions(&self, resource: &ResourcePath, user_id: Option<&U>, specific_group: Option<&G>, request: &Permission) -> Option<PermissionResult<U,G>> {
        let(public, user) = self.find_permissions(resource, user_id, specific_group,request);
        //if public has a equal or deeper path then just return that result.
        let public_path_len = public.as_ref().map(|f|f.path.segments().len()).unwrap_or(0);
        let user_path_len = user.as_ref().map(|f|match f {
            Ok(a) => a.path.segments().len(),
            Err(a) => a.first().unwrap().path.segments().len(),
        }).unwrap_or(0);
        if public_path_len >= user_path_len {
            if let Some(found) = public {
                if allowed_and_has_permission(&found.permission, request) {
                    return Some(PermissionResult::Allowed);
                }else{
                    return Some(PermissionResult::Denied);
                }
            }//else they are equal (at zero), let this fall through to the user check anyway. We will return none there.
        }
        //if we are here the public path is less deep than the user path, so we need to check the user.
        //if this doesn't pass, then we fallback to public permissions (as if they are logged out).
        let user = match user{
            Some(results) => {
                match results {
                    Ok(entry) => {
                        if allowed_and_has_permission(&entry.permission, request) {
                            return Some(PermissionResult::Allowed);
                        }
                        Some(PermissionResult::Denied)
                    },
                    Err(entries) => {
                        if Self::group_request_conflicts(&entries, request) {
                            //we cannot know what to do, pass to the application to handle.
                            let found_entry_path = entries.first().unwrap().path.clone();
                            return Some(PermissionResult::Conflict{conflicting_groups:entries, found_entry_path})
                        } else {
                            //find and check the any entry for permissions.
                            for entry in entries {
                                if allowed_and_has_permission(&entry.permission, request) {
                                    return Some(PermissionResult::Allowed);
                                }
                            }
                        }
                        Some(PermissionResult::Denied)
                    },
                }
            },
            None => None,
        };
        //fallback to public, but use the user option to preserve the information of whether a permission was found or not.
        public
        .map(|f|allowed_and_has_permission(&f.permission, request))
        .map(|b|if b{PermissionResult::Allowed}else{PermissionResult::Denied})
        .or(user)
    }
    ///If the author only has access by way of a group, then the group must be passed in as the as_group parameter.
    pub fn author_can_grant(&self, author:&U, as_group: Option<&G>, resource: &ResourcePath, permissions:&Permissions)-> bool{
        //Can the author grant these permissions?
        //if the author is doing this on the groups behalf, then we need to check the group permissions first.
        //if the author is doing this on their own behalf, then we need to check the user permissions first.
        if let Some(as_group) = as_group {
            return if let Some(entry) = self.find_perm_user_and_group(resource, author, as_group,&Permission::Read) {
                entry.permission.mode == PermissionMode::Allow && entry.shareable().is_some() && entry.shareable().as_ref() <= Some(permissions)
            }else{false}
        }

        if let Some(entry) = self.find_perm_user(resource, author,&Permission::Read) {
            entry.permission.mode == PermissionMode::Allow && entry.shareable().is_some() && entry.shareable().as_ref() <= Some(permissions)
        }else{false}

    }
    pub fn add_permission(&mut self,new_entry: PermEntry<U,G> ) -> Result<Option<PermEntry<U,G>>,()> {
        let PermEntry{grantor,grantor_as_group,grantee,path,permission} = &new_entry;
        //find the Entry for the author and this resource.
        if !self.author_can_grant(grantor, grantor_as_group.as_ref(), path, &permission.permission){
            return Err(());
        }
        //We only allow one entry per resource, so we can just remove the old one and add the new one.
        //WE SIMPLY NEED TO FIND IF THERE IS ONE AT THIS LEVEL...
        //See if there is already an entry for this grantee at this resource.
        //if this is some we need to make sure we need to revoke this permission and issue the new one with new permissions.
        let overwritten_grantee_entry = match grantee{
            Entity::Extant(ExtantEntity::User(u)) => {
                self.user_permissions.entry(path.clone())
                .or_insert_with(FxHashMap::default)
                .insert(u.clone(),new_entry.clone())
            },
            Entity::Extant(ExtantEntity::Group(g))  => {
                //DO MORE CHECKING HERE?
                let test_groups = self.groups_by_user.clone();
                let mut test_group_perms = self.group_permissions.clone();
                assert!(check_logical_consistency(&test_group_perms, &test_groups).is_ok(),"State is already illogical!");
                test_group_perms.entry(path.clone())
                .or_insert_with(FxHashMap::default)
                .insert(g.clone(),new_entry.clone());
                if !check_logical_consistency(&test_group_perms, &test_groups).is_ok(){
                    return Err(());
                }
                self.group_permissions.entry(path.clone())
                .or_insert_with(FxHashMap::default)
                .insert(g.clone(),new_entry.clone())
            },
            Entity::Public => {
                self.public_permissions.insert(path.clone(),new_entry.clone())
            },
        };
        //So 'add' is really like a Put.

        //DO WE CHECK IF THIS MAKES CONFLICTING STATES?
        //For example adding a group to this resource might create a conflict.

        Ok(overwritten_grantee_entry)
    }
}

pub fn check_logical_consistency<U: Eq + Hash + Clone, G: Eq + Hash + Clone>(
    group_permissions: &FxHashMap<ResourcePath, FxHashMap<G, PermEntry<U, G>>>,
    groups_by_user: &FxHashMap<U, FxHashSet<G>>,
) -> Result<(), (Vec<PermEntry<U,G>>,Vec<(ResourcePath,FxHashSet<U>)>)> {
    let mut groups_of_users: FxHashMap<G, FxHashSet<U>> = FxHashMap::default();
    // Populate groups_of_users for efficient lookup
    for (user, groups) in groups_by_user {
        for group in groups.iter() {
            groups_of_users.entry(group.clone()).or_insert_with(FxHashSet::default).insert(user.clone());
        }
    }

    let mut conflict_modes: Vec<PermEntry<U, G>> = Vec::new();
    let mut user_conflicts = Vec::new();
    for (resource, group_perms) in group_permissions {
        let mut allow_groups = FxHashSet::default();
        let mut deny_groups = FxHashSet::default();

        for (group, entry) in group_perms {
            match entry.permission.mode {
                PermissionMode::Allow => {
                    if deny_groups.contains(group) {
                        conflict_modes.push(entry.clone());
                    }
                    allow_groups.insert(group.clone());
                },
                PermissionMode::Deny => {
                    if allow_groups.contains(group) {
                        conflict_modes.push(entry.clone());
                    }
                    deny_groups.insert(group.clone());
                },
            }
        }

        // Check for user overlaps between allow and deny groups
        for allow_group in allow_groups.iter() {
            if let Some(allow_users) = groups_of_users.get(allow_group) {
                for deny_group in deny_groups.iter() {
                    if let Some(deny_users) = groups_of_users.get(deny_group) {
                        let intersection: FxHashSet<_> = allow_users.intersection(deny_users).collect();
                        if !intersection.is_empty() {
                            user_conflicts.push((resource.clone(), intersection.into_iter().cloned().collect()));
                        }
                    }
                }
            }
        }
    }
    if conflict_modes.is_empty() && user_conflicts.is_empty() {
        Ok(())
    } else {
        Err((conflict_modes,user_conflicts))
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
fn allowed_and_has_permission(permission: &PermissionEntry, request: &Permission) -> bool {
    permission.mode == PermissionMode::Allow && has_permission(&permission.permission, request)
}

fn now() -> std::time::Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("SystemTime before UNIX EPOCH!")
}

#[cfg(test)]
mod test_super {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_private_in_root() {
        let root_path = ResourcePath::new("/");
        let private_dir_path = ResourcePath::new("/private_dir/");

        let public_read_permissions = Permissions::new(true, false, false); // Read-only
        let deny_permissions = Permissions::new(true, true, true); // Deny all

        // Root directory - public read access
        let root_perm_entry: PermEntry<i32, i32> = PermEntry {
            permission: PermissionEntry {
                permission: public_read_permissions,
                mode: PermissionMode::Allow,
                expiration: None,
                shareable: None,
            },
            path: root_path,
            grantor: 0, // Assuming 0 is an admin or system user
            grantor_as_group: None,
            grantee: Entity::Public,
        };

        // Private directory - deny read access
        let private_dir_perm_entry = PermEntry {
            permission: PermissionEntry {
                permission: deny_permissions,
                mode: PermissionMode::Deny,
                expiration: None,
                shareable: Some(deny_permissions),
            },
            path: private_dir_path,
            grantor: 0, // Assuming 1 is the user who owns the private directory
            grantor_as_group: None,
            grantee: Entity::Public,
        };

        let perm_entries = vec![root_perm_entry, private_dir_perm_entry];
        let pm = PermissionsManager::new(perm_entries,Vec::new());
        let res = pm.check_permissions(&ResourcePath("/private_dir".to_string()), None, None, &Permission::Read);
        assert_eq!(res, Some(PermissionResult::Denied));
    }
}