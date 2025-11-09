use std::{cell::RefCell, fmt::Debug, hash::Hash};

//rexport rustc_hash
pub use rustc_hash::{FxHashMap, FxHashSet};
use lru::LruCache;

pub mod find;
pub mod group;
pub mod resource;

/// A hierarchical path to a resource, similar to Unix file paths.
///
/// The only reserved character is `/`, which separates path segments.
/// All other UTF-8 characters are allowed. Paths are normalized on creation:
/// - Leading and trailing slashes are removed
/// - Consecutive slashes are collapsed to a single slash
/// - Empty paths become the root path
///
/// # Examples
/// ```
/// # use permitheus::ResourcePath;
/// let path = ResourcePath::new("/some/path/to/resource");
/// assert_eq!(path.segments(), vec!["some", "path", "to", "resource"]);
///
/// let root = ResourcePath::new("/");
/// assert!(root.is_root());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum PermissionMode {
    Allow,
    Deny,
}

/// Policy for resolving conflicts when a user belongs to multiple groups
/// with conflicting Allow/Deny permissions for the same resource.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum ConflictResolution {
    /// Deny access if any group denies (most secure, recommended default)
    DenyWins,
    /// Allow access if any group allows (most permissive)
    AllowWins,
    /// Deny access when conflicts are detected (fail-safe approach)
    ConflictDenies,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(bound(serialize = "U: serde::Serialize, G: serde::Serialize")))]
#[cfg_attr(feature = "serde", serde(bound(deserialize = "U: serde::Deserialize<'de>, G: serde::Deserialize<'de>")))]
pub enum Entity<U,G>{
    User(U),
    Group(G),
    Public,
}

///These should always be unique using the path and grantee.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(bound(serialize = "U: serde::Serialize, G: serde::Serialize")))]
#[cfg_attr(feature = "serde", serde(bound(deserialize = "U: serde::Deserialize<'de>, G: serde::Deserialize<'de>")))]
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
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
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

/// Error returned when attempting to add a permission entry fails.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AddEntryError {
    /// The grantor does not have permission to grant the requested permissions.
    /// This could be because they lack the permission entirely, or they lack
    /// sufficient shareable permissions to delegate.
    GrantorLacksPermission,
}

/// Error returned when attempting to remove a permission entry fails.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum RemoveEntryError {
    /// The entry does not exist at the specified path.
    EntryNotFound,
    /// The revoker is not authorized to remove this entry.
    /// This happens when the revoker is not in the grantor chain.
    NotAuthorized,
}

/// Result of a permission check, including conflict information for auditing.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(bound(serialize = "U: serde::Serialize, G: serde::Serialize")))]
#[cfg_attr(feature = "serde", serde(bound(deserialize = "U: serde::Deserialize<'de>, G: serde::Deserialize<'de>")))]
pub enum PermissionResult<U:Clone + Eq,G:Clone+ Eq>{
    /// Permission entry found and allows the request
    Allowed,
    /// Permission entry found and denies the request
    Denied,
    /// No permission entry found for this resource/user combination
    NotFound,
    /// Conflict detected and resolved according to policy.
    /// Contains the conflicting entries and path for auditing.
    Conflict{
        /// The result after applying the conflict resolution policy
        resolved: bool,
        /// The conflicting permission entries that caused the conflict
        conflicting_groups: Vec<PermissionEntry<U,G>>,
        /// The path where the conflict was found
        found_entry_path: ResourcePath
    },
}

impl<U: Clone + Eq, G: Clone + Eq> PermissionResult<U, G> {
    /// Returns true if access is allowed (either Allowed or Conflict{resolved: true})
    pub fn is_allowed(&self) -> bool {
        match self {
            PermissionResult::Allowed => true,
            PermissionResult::Conflict { resolved, .. } => *resolved,
            _ => false,
        }
    }

    /// Returns true if this result indicates a conflict occurred
    pub fn is_conflict(&self) -> bool {
        matches!(self, PermissionResult::Conflict { .. })
    }

    /// Returns true if no permission entry was found
    pub fn is_not_found(&self) -> bool {
        matches!(self, PermissionResult::NotFound)
    }
}

#[derive(Clone, Debug)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
#[cfg_attr(feature = "serde", serde(bound(serialize = "U: serde::Serialize, G: serde::Serialize")))]
#[cfg_attr(feature = "serde", serde(bound(deserialize = "U: serde::Deserialize<'de>, G: serde::Deserialize<'de>")))]
pub struct UserGroupRelation<U,G>{
    pub user: U,
    pub group: G,
}

impl<U, G> UserGroupRelation<U, G> {
    pub fn new(user: U, group: G) -> Self { Self { user, group } }
}

/// The main permissions manager that handles hierarchical permission checking
/// with inheritance, delegation, and conflict resolution.
///
/// Generic type parameters:
/// - `U`: User identifier type (must be Hash + Eq + Clone)
/// - `G`: Group identifier type (must be Hash + Eq + Clone + Ord)
///
/// # Architecture
///
/// The manager maintains three levels of permissions:
/// 1. **User permissions**: Direct grants to specific users
/// 2. **Group permissions**: Grants to groups that users belong to
/// 3. **Public permissions**: Grants available to everyone (including unauthenticated users)
///
/// When checking permissions, the system searches from the requested path upward
/// through the hierarchy, with deeper (more specific) permissions taking precedence.
///
/// # Conflict Resolution
///
/// When a user belongs to multiple groups with conflicting permissions (e.g., one allows
/// and another denies), the configured `ConflictResolution` policy determines the outcome.
/// See [`ConflictResolution`] for available policies.
///
/// # Examples
///
/// ```
/// # use permitheus::*;
/// // Bootstrap: grant system user full access to root
/// let system_entry = PermissionEntry::new(
///     PermissionsInfo::new(
///         PermissionMode::Allow,
///         Permissions::newrwx(),
///         None,
///         Some(Permissions::newrwx()),
///     ),
///     ResourcePath::new("/"),
///     "system", // grantor (itself for bootstrap)
///     None,
///     Entity::User("system"),
/// );
///
/// let mut manager: PermissionsManager<&str, &str> = PermissionsManager::new(
///     vec![system_entry],
///     vec![],
///     ConflictResolution::DenyWins,
/// );
///
/// // Now system can grant to others
/// let entry = PermissionEntry::new(
///     PermissionsInfo::new(
///         PermissionMode::Allow,
///         Permissions::newrw(),
///         None,
///         None,
///     ),
///     ResourcePath::new("/documents"),
///     "system",
///     None,
///     Entity::User("admin"),
/// );
/// manager.add_entry(entry).unwrap();
///
/// // Check permission
/// let result = manager.request_allowed(
///     &ResourcePath::new("/documents/file.txt"),
///     Some(&"admin"),
///     None,
///     &Permission::Read,
/// );
/// assert!(result.is_allowed());
/// ```
/// Cache key for exact permission lookups
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct CacheKey<U: Clone + Eq + Hash, G: Clone + Eq + Hash> {
    resource: ResourcePath,
    user: Option<U>,
    group: Option<G>,
    permission: Permission,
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
    conflict_policy: ConflictResolution,

    // Performance cache (using RefCell for interior mutability in &self methods)
    /// LRU cache for exact path lookups (bounded to 1000 entries to prevent memory growth)
    exact_cache: RefCell<LruCache<CacheKey<U, G>, PermissionResult<U, G>>>,
}

impl<U, G> PermissionsManager<U, G>
where
    U: Hash + Eq + Clone + Debug,
    G: Hash + Eq + Clone + Debug + Ord,
{
    pub fn new(data: Vec<PermissionEntry<U,G>>,groups:Vec<UserGroupRelation<U,G>>, conflict_policy: ConflictResolution) -> Self {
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
        // Note: We no longer panic on conflicts during initialization since
        // the conflict_policy will handle them at runtime via resolve_conflict().
        // The proactive check is still useful when adding groups/permissions incrementally.
        Self {
            user_permissions,
            group_permissions,
            public_permissions,
            groups_by_user,
            conflict_policy,
            // Initialize cache (1000 entry LRU)
            exact_cache: RefCell::new(LruCache::new(std::num::NonZeroUsize::new(1000).unwrap())),
        }
    }

    /// Exports all permission state for persistence.
    ///
    /// Returns a tuple of:
    /// 1. All permission entries (user, group, and public)
    /// 2. All group memberships
    /// 3. The conflict resolution policy
    ///
    /// This state can be serialized (with the `serde` feature) and later restored
    /// using `PermissionsManager::new()`.
    ///
    /// # Examples
    ///
    /// ```
    /// # use permitheus::*;
    /// # let manager: PermissionsManager<&str, &str> = PermissionsManager::new(vec![], vec![], ConflictResolution::DenyWins);
    /// // Export state
    /// let (entries, groups, policy) = manager.dump();
    ///
    /// // Later, restore state
    /// let restored = PermissionsManager::new(entries, groups, policy);
    /// ```
    #[cfg_attr(feature = "serde", doc = r#"
With the `serde` feature enabled:

```
# use permitheus::*;
# let manager: PermissionsManager<String, String> = PermissionsManager::new(vec![], vec![], ConflictResolution::DenyWins);
// Serialize to JSON
let dump = manager.dump();
let json = serde_json::to_string(&dump).unwrap();

// Save to file (use temp dir for tests)
let temp_path = std::env::temp_dir().join("permissions.json");
std::fs::write(&temp_path, &json).unwrap();

// Deserialize from JSON
let json = std::fs::read_to_string(&temp_path).unwrap();
let (entries, groups, policy): (Vec<PermissionEntry<String, String>>, Vec<UserGroupRelation<String, String>>, ConflictResolution) = serde_json::from_str(&json).unwrap();
let restored: PermissionsManager<String, String> = PermissionsManager::new(entries, groups, policy);

// Cleanup
std::fs::remove_file(&temp_path).ok();
```
"#)]
    pub fn dump(&self) -> (Vec<PermissionEntry<U, G>>, Vec<UserGroupRelation<U, G>>, ConflictResolution) {
        // Flatten user permissions
        let mut entries = Vec::new();
        for (_path, user_map) in &self.user_permissions {
            for (_user, entry) in user_map {
                entries.push(entry.clone());
            }
        }

        // Flatten group permissions
        for (_path, group_map) in &self.group_permissions {
            for (_group, entry) in group_map {
                entries.push(entry.clone());
            }
        }

        // Flatten public permissions
        for (_path, entry) in &self.public_permissions {
            entries.push(entry.clone());
        }

        // Flatten group memberships
        let mut groups = Vec::new();
        for (user, user_groups) in &self.groups_by_user {
            for group in user_groups {
                groups.push(UserGroupRelation::new(user.clone(), group.clone()));
            }
        }

        (entries, groups, self.conflict_policy)
    }

    /// Convenience method to check if a resource is publicly accessible for a given permission.
    /// Equivalent to `request_allowed(resource, None, None, permission).is_allowed()`.
    pub fn is_public(&self, resource: &ResourcePath, request: &Permission) -> bool {
        self.request_allowed(resource, None, None, request).is_allowed()
    }

    /// Convenience method to check if a user can access a resource.
    /// Returns true if the user is allowed, false otherwise (including conflicts resolved to deny).
    ///
    /// For detailed information including conflict detection, use [`request_allowed`](Self::request_allowed).
    pub fn user_can_access(&self, resource: &ResourcePath, user: &U, permission: &Permission) -> bool {
        self.request_allowed(resource, Some(user), None, permission).is_allowed()
    }

    /// Returns an iterator over all raw permission entries that directly apply to a user.
    ///
    /// This includes:
    /// - Direct user permissions (Entity::User)
    /// - Group permissions for groups the user belongs to (Entity::Group)
    ///
    /// This does NOT include:
    /// - Public permissions (use `request_allowed` with `user_id = None` for those)
    /// - Inherited permissions from parent paths
    ///
    /// # Important
    ///
    /// This returns the raw permission *entries*, not effective permissions after inheritance.
    /// For example, if a user has permission on `/`, this method will only return that single
    /// entry, not all paths under `/`. To check effective permissions for a specific resource,
    /// use [`request_allowed`](Self::request_allowed).
    ///
    /// # Examples
    ///
    /// ```
    /// # use permitheus::*;
    /// # let manager: PermissionsManager<&str, &str> = PermissionsManager::new(vec![], vec![], ConflictResolution::DenyWins);
    /// for (path, entry) in manager.list_user_permissions(&"alice") {
    ///     println!("Permission on {}: {:?}", path.segments().join("/"), entry.permissions());
    /// }
    /// ```
    pub fn list_user_permissions<'a>(&'a self, user: &'a U)
        -> impl Iterator<Item = (&'a ResourcePath, &'a PermissionEntry<U,G>)> + 'a
    {
        // Get user's direct permissions
        let user_perms = self.user_permissions.iter()
            .flat_map(move |(path, user_map)| {
                user_map.get(user).map(|entry| (path, entry))
            });

        // Get user's group permissions
        let group_perms = self.groups_by_user.get(user)
            .into_iter()
            .flat_map(move |user_groups| {
                self.group_permissions.iter()
                    .flat_map(move |(path, group_map)| {
                        group_map.iter()
                            .filter(move |(group_id, _)| user_groups.contains(*group_id))
                            .map(move |(_, entry)| (path, entry))
                    })
            });

        // Chain them together
        user_perms.chain(group_perms)
    }
    pub fn request_allowed(&self, resource: &ResourcePath, user_id: Option<&U>, specific_group: Option<&G>, request: &Permission) -> PermissionResult<U,G> {
        // Create cache key
        let cache_key = CacheKey {
            resource: resource.clone(),
            user: user_id.cloned(),
            group: specific_group.cloned(),
            permission: *request,
        };

        // Check exact cache first (hot path optimization)
        if let Some(cached_result) = self.exact_cache.borrow_mut().get(&cache_key) {
            return cached_result.clone();
        }

        // Cache miss - do the full permission lookup
        let result = self.request_allowed_uncached(resource, user_id, specific_group, request);

        // Cache the result
        self.exact_cache.borrow_mut().put(cache_key, result.clone());

        result
    }

    /// Internal uncached implementation of request_allowed
    fn request_allowed_uncached(&self, resource: &ResourcePath, user_id: Option<&U>, specific_group: Option<&G>, request: &Permission) -> PermissionResult<U,G> {
        let(public, user) = self.find_permissions(resource, user_id, specific_group,request);
        //if public has a equal or deeper path then just return that result.
        let public_path_len = public.as_ref().map(|f|f.path.segments().len()).unwrap_or(0);
        let user_path_len = user.as_ref().map(|f|match f {
            Ok(a) => a.path.segments().len(),
            Err(a) => a.first().unwrap().path.segments().len(),
        }).unwrap_or(0);
        if public_path_len >= user_path_len {
            if let Some(found) = public {
                return if allowed_and_has_permission(&found.permission, request) {
                    PermissionResult::Allowed
                }else{
                    PermissionResult::Denied
                };
            }//else they are equal let this fall through to the user check anyway. We will return none there.
        }
        //if we are here the public path is less deep than the user path, so we need to check the user.
        //if this doesn't pass, then we fallback to public permissions (as if they are logged out).
        match user{
            Some(results) => {
                match results {
                    Ok(entry) => {
                        if allowed_and_has_permission(&entry.permission, request) {
                            return PermissionResult::Allowed;
                        }
                        PermissionResult::Denied
                    },
                    Err(entries) => {
                        if Self::group_request_conflicts(&entries, request) {
                            // Conflict detected - apply resolution policy
                            let found_entry_path = entries.first().unwrap().path.clone();
                            let resolved = self.resolve_conflict(&entries, request);
                            PermissionResult::Conflict {
                                resolved,
                                conflicting_groups: entries,
                                found_entry_path,
                            }
                        } else {
                            //find and check if any entry allows.
                            for entry in entries {
                                if allowed_and_has_permission(&entry.permission, request) {
                                    return PermissionResult::Allowed;
                                }
                            }
                            PermissionResult::Denied
                        }
                    },
                }
            },
            None => {
                // No user permission found, fall back to public
                if let Some(found) = public {
                    if allowed_and_has_permission(&found.permission, request) {
                        PermissionResult::Allowed
                    }else{
                        PermissionResult::Denied
                    }
                } else {
                    PermissionResult::NotFound
                }
            },
        }
    }
    /// Applies the conflict resolution policy to determine the final access decision
    fn resolve_conflict(&self, entries: &[PermissionEntry<U,G>], request: &Permission) -> bool {
        match self.conflict_policy {
            ConflictResolution::DenyWins => {
                // If any group denies, deny access
                for entry in entries {
                    if entry.permission.mode == PermissionMode::Deny && request.has_permission(&entry.permissions()) {
                        return false;
                    }
                }
                // Otherwise check if any allows
                for entry in entries {
                    if allowed_and_has_permission(&entry.permission, request) {
                        return true;
                    }
                }
                false
            }
            ConflictResolution::AllowWins => {
                // If any group allows, allow access
                for entry in entries {
                    if allowed_and_has_permission(&entry.permission, request) {
                        return true;
                    }
                }
                false
            }
            ConflictResolution::ConflictDenies => {
                // Any conflict results in denial
                false
            }
        }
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
    /// Adds a permission entry. Returns the previously existing entry for this
    /// grantee at this exact path, if any. Note: This may create permission conflicts
    /// which will be resolved at runtime according to the configured ConflictResolution policy.
    pub fn add_entry(&mut self, new_entry: PermissionEntry<U,G>) -> Result<Option<PermissionEntry<U,G>>, AddEntryError> {
        // Check if grantor has permission to grant
        if !self.grantor_can_grant(&new_entry) {
            return Err(AddEntryError::GrantorLacksPermission);
        }

        let PermissionEntry{grantee,path,..} = &new_entry;

        // Insert the entry and return any previously existing entry for this grantee at this path
        let overwritten_entry = match grantee {
            Entity::User(u) => {
                self.user_permissions
                    .entry(path.clone())
                    .or_insert_with(FxHashMap::default)
                    .insert(u.clone(), new_entry)
            },
            Entity::Group(g) => {
                self.group_permissions
                    .entry(path.clone())
                    .or_insert_with(FxHashMap::default)
                    .insert(g.clone(), new_entry)
            },
            Entity::Public => {
                self.public_permissions.insert(path.clone(), new_entry)
            },
        };

        // Clear cache since permissions changed
        self.exact_cache.borrow_mut().clear();

        Ok(overwritten_entry)
    }
    /// Removes a permission entry. The revoker must be in the grantor chain for this entry.
    /// This function requires the resource path to be the path *where the entry is found*, not just any path.
    /// Returns the removed entry on success.
    pub fn remove_entry(&mut self, revoker:&U, resource:&ResourcePath, grantee:&Entity<U,G>)->Result<PermissionEntry<U, G>, RemoveEntryError>{
        //because we have a chain of grantors, any grantor can revoke any entry in their down line.

        let target = match grantee{
            Entity::User(u)=> {
                self.user_permissions.get(resource).and_then(|f|f.get(u))
            },
            Entity::Group(g) => {
                self.group_permissions.get(resource).and_then(|f|f.get(g))
            },
            Entity::Public => {
                self.public_permissions.get(resource)
            },
        };

        let target = target.ok_or(RemoveEntryError::EntryNotFound)?;

        let PermissionEntry{grantee:found_grantee, grantor_as_group,..} = target;
        if grantee != found_grantee{
            // This should never happen - indicates internal inconsistency
            eprintln!("The grantee does not match the found grantee. This is a library bug.");
            return Err(RemoveEntryError::EntryNotFound);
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
            return Err(RemoveEntryError::NotAuthorized);
        }
        //remove the entry

        let removed = match grantee{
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
        };

        // Clear cache since permissions changed
        self.exact_cache.borrow_mut().clear();

        removed.ok_or(RemoveEntryError::EntryNotFound)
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
