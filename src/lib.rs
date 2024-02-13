use std::{fmt::Debug, hash::Hash};

//rexport rustc_hash
pub use rustc_hash::{FxHashMap, FxHashSet};

use crate::group::check_logical_consistency;

pub mod find;
pub mod group;
pub mod resource;

///The only reserved char is '/', otherwise any utf-8 char is allowed as path segments.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourcePath(String);

impl ResourcePath {
    const ROOT_MARKER: &'static str = "";

    pub fn new(path: &str) -> Self {
        // Trim leading and trailing spaces and slashes.
        let trimmed_path = path.trim().trim_start_matches('/').trim_end_matches('/');
        // Collapse consecutive slashes to a single slash within the path,
        // then check if the resulting path is empty or not.
        let normalized_path = if trimmed_path.is_empty() {
            // If the path is effectively root, use the ROOT_MARKER.
            Self::ROOT_MARKER.to_string()
        } else {
            // Collapse consecutive slashes and retain single slashes between segments.
            trimmed_path.split('/')
                        .filter(|s| !s.is_empty())
                        .collect::<Vec<&str>>()
                        .join("/")
        };

        ResourcePath(normalized_path)
    }
    pub fn new_from_segments(segments: &[&str]) -> Self {
        ResourcePath::new(segments.join("/").as_str())
    }
    pub fn pop(&self)->Self{
        let mut segments = self.segments();
        segments.pop();
        Self::new_from_segments(segments.as_slice())
    }
    pub fn is_root(&self) -> bool {
        self.0 == Self::ROOT_MARKER
    }

    pub fn segments(&self) -> Vec<&str> {
        if self.0 == Self::ROOT_MARKER {
            vec![]
        } else {
            self.0.split('/').collect()
        }
    }
    pub fn is_within(&self, other: &Self) -> bool {
        self.0.starts_with(&other.0)
    }
    pub fn remainder(&self, prefix: &Self) -> Self {
        let mut segments = self.segments();
        let prefix_segments = prefix.segments();
        for _ in 0..prefix_segments.len() {
            segments.remove(0);
        }
        Self::new_from_segments(segments.as_slice())
    }
    pub fn prepend(&self, prefix: &Self) -> Self {
        let mut segments = prefix.segments();
        let self_segments = self.segments();
        segments.extend(self_segments);
        Self::new_from_segments(segments.as_slice())
    }
}


#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Permission{
    Read,
    Write,
    Execute,
}

impl Permission {
    pub fn has_permission(&self, permission: &Permissions) -> bool {
        match self {
            Permission::Read => permission.read(),
            Permission::Write => permission.write(),
            Permission::Execute => permission.execute(),
        }
    }
}

#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Permissions{
    read: bool,
    write:bool,
    execute:bool,
}
impl Permissions {
    pub fn new(read: bool, write: bool, execute: bool) -> Self { Self { read, write, execute } }
    pub fn newr() -> Self { Self { read: true, write: false, execute: false } }
    pub fn neww() -> Self { Self { read: false, write: true, execute: false } }
    pub fn newx() -> Self { Self { read: false, write: false, execute: true } }
    pub fn newrw() -> Self { Self { read: true, write: true, execute: false } }
    pub fn newrx() -> Self { Self { read: true, write: false, execute: true } }
    pub fn newwx() -> Self { Self { read: false, write: true, execute: true } }
    pub fn newrwx() -> Self { Self { read: true, write: true, execute: true } }
    pub fn read(&self) -> bool { self.read }
    pub fn write(&self) -> bool { self.write }
    pub fn execute(&self) -> bool { self.execute }
    pub fn triple_set(&self) -> FxHashSet<Permission>{
        let mut set = FxHashSet::with_capacity_and_hasher(3,Default::default());
        if self.read{
            set.insert(Permission::Read);
        }
        if self.write{
            set.insert(Permission::Write);
        }
        if self.execute{
            set.insert(Permission::Execute);
        }
        set
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionMode {
    Allow,
    Deny,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub enum Entity<U,G>{
    User(U),
    Group(G),
    Public,
}

///These should always be unique using the path and grantee.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PermissionEntry<U:Clone,G:Clone> {
    pub permission: PermissionsInfo,
    pub path: ResourcePath,
    pub grantor: U,
    pub grantor_as_group: Option<G>,
    pub grantee: Entity<U,G>,
}
impl<U:Clone,G:Clone> PermissionEntry<U, G> {
    pub fn new(permission: PermissionsInfo, path: ResourcePath, grantor: U, grantor_as_group: Option<G>, grantee: Entity<U,G>) -> Self {
        Self { permission, path, grantor, grantor_as_group, grantee }
    }
    pub fn permissions(&self) -> &Permissions {
        &self.permission.permissions
    }
    pub fn expiration(&self) -> &Option<std::time::Duration> {
        &self.permission.expiration
    }
    pub fn shareable(&self) -> &Option<Permissions> {
        &self.permission.shareable
    }
    pub fn incompatible_with_request(&self, request: &Permission) -> bool {
        self.permission.incompatible_with_request(request)
    }
}
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
pub struct PermissionsInfo {
    mode: PermissionMode,
    permissions: Permissions,
    /// None means no expiration, Duration is since unix epoch.
    expiration: Option<std::time::Duration>,
    /// None means no sharing allowed, Some means sharing with only these permissions
    shareable: Option<Permissions>,
}
impl PermissionsInfo {
    pub fn new(mode: PermissionMode, permission: Permissions, expiration: Option<std::time::Duration>, shareable: Option<Permissions>) -> Self {
        Self { mode, permissions: permission, expiration, shareable }
    }
    pub fn read(&self) -> bool { self.permissions.read() }
    pub fn write(&self) -> bool { self.permissions.write() }
    pub fn execute(&self) -> bool { self.permissions.execute() }
    pub fn incompatible_with_request(&self, request: &Permission) -> bool {
        match self.mode {
            PermissionMode::Allow => false,
            PermissionMode::Deny => !request.has_permission(&self.permissions),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PermissionResult<U:Clone + Eq,G:Clone+ Eq>{
    Allowed,
    Denied,
    Conflict{conflicting_groups:Vec<PermissionEntry<U,G>>, found_entry_path:ResourcePath},
}
pub struct UserGroupRelation<U,G>{
    user: U,
    group: G,
}

impl<U, G> UserGroupRelation<U, G> {
    pub fn new(user: U, group: G) -> Self { Self { user, group } }
}

pub struct PermissionsManager<U,G>
where
    U: Hash + Eq + Clone,
    G: Hash + Eq + Clone,
{
    user_permissions: FxHashMap<ResourcePath,FxHashMap<U,PermissionEntry<U,G>>>,
    group_permissions: FxHashMap<ResourcePath,FxHashMap<G,PermissionEntry<U,G>>>,
    public_permissions: FxHashMap<ResourcePath,PermissionEntry<U,G>>,
    groups_by_user: FxHashMap<U,FxHashSet<G>>,
}

impl<U, G> PermissionsManager<U, G>
where
    U: Hash + Eq + Clone + Debug,
    G: Hash + Eq + Clone + Debug + Ord,
{
    pub fn new(data: Vec<PermissionEntry<U,G>>,groups:Vec<UserGroupRelation<U,G>>) -> Self {
        let mut user_permissions = FxHashMap::default();
        let mut group_permissions = FxHashMap::default();
        let mut public_permissions = FxHashMap::default();
        let mut groups_by_user = FxHashMap::default();
        for entry in data {
            match entry.grantee.clone() {
                Entity::User(user) => {
                    user_permissions
                        .entry(entry.path.clone())
                        .or_insert_with(FxHashMap::default)
                        .insert(user.clone(), entry);
                }
                Entity::Group(group) => {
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
        for UserGroupRelation { user, group } in groups {
            groups_by_user
                .entry(user)
                .or_insert_with(FxHashSet::default)
                .insert(group.clone());
        }
        match check_logical_consistency(&group_permissions, &groups_by_user){
            Ok(_) => (),
            Err(e) => {
                panic!("Group permissions are in conflict : {:?}",e);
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
            allowed_and_has_permission(&entry.permission, request)
        } else {
            false
        }
    }
    pub fn request_allowed(&self, resource: &ResourcePath, user_id: Option<&U>, specific_group: Option<&G>, request: &Permission) -> Option<bool> {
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
                    return Some(true);
                }else{
                    return Some(false);
                }
            }//else they are equal let this fall through to the user check anyway. We will return none there.
        }
        //if we are here the public path is less deep than the user path, so we need to check the user.
        //if this doesn't pass, then we fallback to public permissions (as if they are logged out).
        let user = match user{
            Some(results) => {
                match results {
                    Ok(entry) => {
                        if allowed_and_has_permission(&entry.permission, request) {
                            return Some(true);
                        }
                        Some(false)
                    },
                    Err(entries) => {
                        if Self::group_request_conflicts(&entries, request) {
                            //we cannot know what to do, pass to the application to handle.
                            let _found_entry_path = entries.first().unwrap().path.clone();
                            unimplemented!();
                        } else {
                            //find and check the any entry for permissions.
                            for entry in entries {
                                if allowed_and_has_permission(&entry.permission, request) {
                                    return Some(true);
                                }
                            }
                        }
                        Some(false)
                    },
                }
            },
            None => None,
        };
        //fallback to public, but use the user option to preserve the information of whether a permission was found or not.
        public
        .map(|f|allowed_and_has_permission(&f.permission, request))
        //.map(|b|if b{PermissionResult::Allowed}else{PermissionResult::Denied})
        .or(user)
    }
    ///If the author only has access by way of a group, then the group must be passed in as the as_group parameter.
    fn grantor_can_grant(&self, new_entry: &PermissionEntry<U,G>)-> bool{
        let PermissionEntry{path, grantor,grantor_as_group,permission,..} = &new_entry;
        let permissions = &permission.permissions;
        let shareable_pemrissions = permission.shareable;
        //Can the author grant these permissions?
        //if the author is doing this on the groups behalf, then we need to check the group permissions first.
        //if the author is doing this on their own behalf, then we need to check the user permissions first.
        if let Some(as_group) = grantor_as_group {
            if let Some(groups) = self.groups_by_user.get(&grantor) {
                if !groups.contains(as_group){
                    return false
                }
                for perm in permissions.triple_set(){
                    if let Some(f) = self.find_perm_user_and_group(path, grantor, as_group, &perm){
                        if let Some(share) = f.shareable() {
                            if permissions.triple_set().is_subset(&share.triple_set()) && shareable_pemrissions.map(|f|f.triple_set().is_subset(&share.triple_set())).unwrap_or(true) {
                                continue;
                            }
                        }
                    }
                    return false;
                }
            }
        }else{
            for perm in permissions.triple_set(){
                if let Some(f) = self.find_perm_user(path, grantor, &perm){
                    if let Some(share) = f.shareable() {
                        if permissions.triple_set().is_subset(&share.triple_set()) && shareable_pemrissions.map(|f|f.triple_set().is_subset(&share.triple_set())).unwrap_or(true) {
                            continue;
                        }
                    }
                }
                return false;
            }
        }
        true
    }
    ///This assumes the author can grant these permissions. (Run grantor_can_grant first)
    fn add_entry_check_conflicts(&mut self,new_entry: PermissionEntry<U,G> ) -> Result<Option<PermissionEntry<U,G>>,Vec<Vec<PermissionEntry<U,G>>>> {
        let PermissionEntry{grantee,path,..} = &new_entry;
        //We only allow one entry per resource, so we can just remove the old one and add the new one.
        //WE SIMPLY NEED TO FIND IF THERE IS ONE AT THIS LEVEL...
        //See if there is already an entry for this grantee at this resource.
        //if this is some we need to make sure we need to revoke this permission and issue the new one with new permissions.
        let overwritten_grantee_entry = match grantee{
            Entity::User(u) => {
                self.user_permissions.entry(path.clone())
                .or_insert_with(FxHashMap::default)
                .insert(u.clone(),new_entry.clone())
            },
            Entity::Group(g)  => {
                let test_groups = self.groups_by_user.clone();
                let mut test_group_perms = self.group_permissions.clone();
                if let Err(e) = check_logical_consistency(&test_group_perms, &test_groups){
                    //we panic here since our request_allowed will panic if called, even before adding this function.
                    panic!("State is already illogical! : {:?}",e);
                    // eprintln!("State is already illogical!");
                    // return Err(e);
                }
                test_group_perms.entry(path.clone())
                .or_insert_with(FxHashMap::default)
                .insert(g.clone(),new_entry.clone());
                if let Err(e) = check_logical_consistency(&test_group_perms, &test_groups){
                    eprintln!("State became conflicted!");
                    return Err(e);
                }
                self.group_permissions.entry(path.clone())
                .or_insert_with(FxHashMap::default)
                .insert(g.clone(),new_entry.clone())
            },
            Entity::Public => {
                self.public_permissions.insert(path.clone(),new_entry.clone())
            },
        };
        Ok(overwritten_grantee_entry)
    }
    //This will ensure the grantor can grant && the entry does not generate conflicting permissions.
    pub fn add_entry(&mut self,new_entry: PermissionEntry<U,G> ) -> Result<Option<PermissionEntry<U,G>>,Option<Vec<Vec<PermissionEntry<U,G>>>>> {
        match self.grantor_can_grant(&new_entry){
            true => {
                match self.add_entry_check_conflicts(new_entry){
                    Ok(a) => Ok(a),
                    Err(e) => Err(Some(e)),
                }
            },
            false => Err(None),

        }
    }
    ///This function requires the resource path to be the path *where the entry is found*. Not just a 'path'.
    pub fn remove_entry(&mut self, revoker:&U, resource:&ResourcePath, grantee:&Entity<U,G>)->Result<Option<PermissionEntry<U, G>>,()>{
        //because we have a chain of grantors, any grantor can revoke any entry in their down line.

        let target = match grantee{
            Entity::User(u)=> {
                self.user_permissions.get(resource).map(|f|f.get(u)).flatten()
            },
            Entity::Group(g) => {
                self.group_permissions.get(resource).map(|f|f.get(g)).flatten()
            },
            Entity::Public => {
                self.public_permissions.get(resource)
            },
        };
        if target.is_none(){
            return Err(());
        }
        let PermissionEntry{grantee:found_grantee, grantor_as_group,..} = target.unwrap();
        if grantee != found_grantee{ //some sort of implementation error from the application? Or from our lib...
            //maybe panic this?
            //this is a pretty ambiguous state we are in.
            eprintln!("The grantee does not match the found grantee. Not sure if this is this library's fault or the application's.");
            return Err(());
        }

        //if the grantor is not the author, then we need to check the grantor chain.
        //we need two iterators, one for the user perms, and one for the groups.
        //we need to order them so the longest path is first
        //then we need to peek the next one and advance the iter that has the longest path.
        //if they tie, use the user perms first.

        let mut user_chain = self.get_all_perm_user(&resource, revoker).unwrap_or(Vec::new());
        let mut group_chain = self.get_all_perm_group(&resource, revoker);
        user_chain.sort_by(|a,b| b.path.segments().len().cmp(&a.path.segments().len()));
        group_chain.sort_by(|a,b| b.path.segments().len().cmp(&a.path.segments().len()));
        let mut uc = user_chain.into_iter().peekable();
        let mut gc = group_chain.into_iter().peekable();
        let mut found = false;
        loop {
            let entry = match (uc.peek(),gc.peek()){
                (Some(u),Some(g)) => {
                    if u.path.segments().len() >= g.path.segments().len(){
                        uc.next().unwrap()
                    }else{
                        gc.next().unwrap()
                    }
                },
                (Some(_),None) => {
                    uc.next().unwrap()
                },
                (None,Some(_)) => {
                    gc.next().unwrap()
                },
                (None,None) => break,
            };
            if grantor_as_group.is_some() && entry.grantor_as_group.as_ref() == grantor_as_group.as_ref() {
                //this must match the target entry, else revoker cannot deal remove this entry
                //we check this first, so that if the user has been removed from the group, they *cannot* revoke any old granted entries
                if self.groups_by_user.get(revoker).map(|f|f.contains(grantor_as_group.as_ref().unwrap())).unwrap_or(false){
                    found = true;
                    break;
                }
            }else if &entry.grantor == revoker {
                found = true;
                break;
            }
        }
        if !found {
            return Err(());
        }
        //remove the entry

        Ok(match grantee{
            Entity::User(u)=> {
                self.user_permissions.entry(resource.clone())
                .or_insert_with(FxHashMap::default)
                .remove(u)
            },
            Entity::Group(g) => {
                self.group_permissions.entry(resource.clone())
                .or_insert_with(FxHashMap::default)
                .remove(g)
            },
            Entity::Public => {
                self.public_permissions.remove(resource)
            },
        })
    }
}

// Helper function to check if a permission entry has not expired
pub fn not_expired(expiration: &Option<std::time::Duration>) -> bool {
    match expiration {
        Some(expiry_date) => now() < *expiry_date,
        None => true, // No expiration means it's not expired
    }
}
// Helper function to check a single permission entry against the requested permission
pub fn allowed_and_has_permission(permission: &PermissionsInfo, request: &Permission) -> bool {
    permission.mode == PermissionMode::Allow && request.has_permission(&permission.permissions)
}

fn now() -> std::time::Duration {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("SystemTime before UNIX EPOCH!")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normalization() {
        let path = ResourcePath::new("/some/path//to/dir/");
        assert_eq!(path.0, "some/path/to/dir");
    }

    #[test]
    fn test_root_path() {
        let root_path = ResourcePath::new("/");
        assert_eq!(root_path.0, ResourcePath::ROOT_MARKER);
    }

    #[test]
    fn test_empty_path() {
        let empty_path = ResourcePath::new("");
        assert_eq!(empty_path.0, ResourcePath::ROOT_MARKER);
    }

    #[test]
    fn test_segments() {
        let path = ResourcePath::new("/some/path/to/dir/");
        let segments = path.segments();
        assert_eq!(segments, vec!["some", "path", "to", "dir"]);
    }

    #[test]
    fn test_root_segments() {
        let root_path = ResourcePath::new("/");
        let segments = root_path.segments();
        assert!(segments.is_empty());
    }

    #[test]
    fn test_new_from_segments() {
        let path = ResourcePath::new_from_segments(&["some", "path", "to", "dir"]);
        assert_eq!(path.0, "some/path/to/dir");
    }

    #[test]
    fn test_pop() {
        let path = ResourcePath::new("/some/path/to/file.ext");
        let popped_path = path.pop();
        assert_eq!(popped_path.0, "some/path/to");
    }

    #[test]
    fn test_pop_to_root() {
        let path = ResourcePath::new("/some/");
        let popped_path = path.pop();
        assert_eq!(popped_path.0, ResourcePath::ROOT_MARKER);
    }
    #[test]
    fn test_is_within() {
        let path = ResourcePath::new("/some/path/to/file.ext");
        let parent_path = ResourcePath::new("/some/path/to");
        let other_path = ResourcePath::new("/some/path/too");
        assert!(path.is_within(&parent_path));
        assert!(!path.is_within(&other_path));
        assert!(path.is_within(&path));
    }
    #[test]
    fn test_remainder() {
        let path = ResourcePath::new("/some/path/to/file.ext");
        let parent_path = ResourcePath::new("/some/path/to");
        let remainder = path.remainder(&parent_path);
        assert_eq!(remainder, ResourcePath::new("file.ext"));
    }
    #[test]
    fn test_prepend() {
        let path = ResourcePath::new("file.ext");
        let parent_path = ResourcePath::new("/some/path/to");
        let new_path = path.prepend(&parent_path);
        assert_eq!(new_path, ResourcePath::new("/some/path/to/file.ext"));
    }
    #[test]
    fn simulate_moved_resource(){
        let src = ResourcePath::new("/some/path/to");
        let dst = ResourcePath::new("/some/path/too");
        let path_1 = ResourcePath::new("/some/path/to/file.ext");
        let path_2 = ResourcePath::new("/some/path/to/some/other/file.ext");
        let path_3 = ResourcePath::new("/some/path/to");
        assert_eq!(path_1.remainder(&src).prepend(&dst),ResourcePath::new("/some/path/too/file.ext"));
        assert_eq!(path_2.remainder(&src).prepend(&dst),ResourcePath::new("/some/path/too/some/other/file.ext"));
        assert_eq!(path_3.remainder(&src).prepend(&dst),ResourcePath::new("/some/path/too"));
    }
}
