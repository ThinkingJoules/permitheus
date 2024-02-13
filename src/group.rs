use rustc_hash::{FxHashMap, FxHashSet};

use crate::{not_expired, PermissionEntry, Permission, PermissionMode, PermissionsManager, ResourcePath};
use std::hash::Hash;
use std::fmt::Debug;

impl<U, G> PermissionsManager<U, G>
where
    U: Hash + Eq + Clone + Debug,
    G: Hash + Eq + Clone + Debug + Ord,
{
    ///Finds the correct permissions (follows inheritance and group membership) for a user and resource.
    pub fn find_perm_user_and_group(&self, resource: &ResourcePath, user_id: &U, specific_group:&G, request: &Permission) -> Option<PermissionEntry<U,G>> {
        match self.groups_by_user
        .get(user_id)
        .and_then(|f|f.get(specific_group)){
            None => return None,
            Some(_) => (),
        }
        find_perm_user_and_group(&self.group_permissions, resource, specific_group, request).cloned()
    }

    pub fn find_perms_user_in_group(&self, resource: &ResourcePath, user: &U)->Option<Vec<PermissionEntry<U,G>>>{
        //this might be ambiguous or conflicting, we just need to gather info not make decisions.
        //in theory it can't be conflicting if the check_logical_consistency is ran before group membership changes or
        let mut current_path = resource.clone();
        loop {
            let found = self.get_group_permissions_by_user(&current_path, user);
            if !found.is_empty(){//we return the deepest path we find with group permissions.
                return Some(found);
            }
            if current_path.is_root() {
                break;
            }
            current_path = current_path.pop();
        }
        None
    }
    pub fn group_request_conflicts(permissions: &[PermissionEntry<U,G>], request: &Permission) -> bool {
        //first we see if there are conflicting modes present.
        let mut found_allow = false;
        let mut found_deny = false;
        for entry in permissions {
            if request.has_permission(&entry.permissions()) {
                if entry.permission.mode == PermissionMode::Allow {
                    found_allow = true;
                } else {
                    found_deny = true;
                }
                if found_allow && found_deny {
                    return true;
                }
            }
        }
        false
    }
    pub fn get_group_permissions_by_group(&self,current_path: &ResourcePath, group: &G) -> Option<PermissionEntry<U,G>> {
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
    pub fn get_group_permissions_by_user(&self, current_path: &ResourcePath, user_id: &U) -> Vec<PermissionEntry<U,G>> {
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
    pub fn add_user_to_group(&mut self, user: U, group: G) -> Result<bool,Vec<Vec<PermissionEntry<U,G>>>> {
        let mut test_groups = self.groups_by_user.clone();
        let test_group_perms = self.group_permissions.clone();
        if let Err(e) = check_logical_consistency(&test_group_perms, &test_groups){
            //we panic here since our request_allowed will panic if called, even before adding this function.
            panic!("State is already illogical! : {:?}",e);
            // eprintln!("State is already illogical!");
            // return Err(e);
        }
        let added = test_groups.entry(user).or_insert_with(FxHashSet::default).insert(group);
        if let Err(e) = check_logical_consistency(&test_group_perms, &test_groups){
            eprintln!("State became conflicted!");
            return Err(e);
        }
        self.groups_by_user = test_groups;
        Ok(added)
    }
    pub fn remove_user_from_group(&mut self, user: U, group: G) -> bool {
        if let Some(groups) = self.groups_by_user.get_mut(&user){
            return groups.remove(&group);
        }
        false
    }
    pub fn get_all_perm_group(&self, resource: &ResourcePath, user: &U) -> Vec<PermissionEntry<U,G>> {
        let mut current_path = resource.clone();
        let mut found = Vec::new();
        loop {
            let entries = self.get_group_permissions_by_user(&current_path, user);
            found.extend(entries.into_iter());

            if current_path.is_root() {
                break;
            }
            current_path = current_path.pop();
        }
        found
    }
}

///Finds the correct permissions (follows inheritance and group membership) for a group and resource.
///Assumes user is indeed in the group.
pub fn find_perm_user_and_group<'a, U: Eq + Hash + Clone, G: Eq + Hash + Clone>(
    group_permissions: &'a FxHashMap<ResourcePath, FxHashMap<G, PermissionEntry<U, G>>>,
    resource: &ResourcePath,
    specific_group:&G,
    request: &Permission
) -> Option<&'a PermissionEntry<U,G>> {
    let mut current_path = resource.clone();
    loop {
        if let Some(group_perms) = group_permissions.get(&current_path) {
            if let Some(entry) = group_perms.get(specific_group) {
                if not_expired(&entry.expiration()) {
                    if !(entry.permission.mode == PermissionMode::Deny && !request.has_permission(&entry.permissions())) {
                        return Some(entry);
                    }
                }
            }
        }
        if current_path.is_root() {
            break;
        }
        current_path = current_path.pop();
    }
    None
}
pub fn check_logical_consistency<U: Eq + Hash + Clone, G: Eq + Hash + Clone + Ord>(
    group_permissions: &FxHashMap<ResourcePath, FxHashMap<G, PermissionEntry<U, G>>>,
    groups_by_user: &FxHashMap<U, FxHashSet<G>>,
) -> Result<(), Vec<Vec<PermissionEntry<U,G>>>> {
    // Convert group_permissions to a more useful structure
    let mut group_resources: FxHashMap<&G, (FxHashSet<&ResourcePath>, &PermissionEntry<U, G>)> = FxHashMap::default();

    // Example conversion, replace with actual logic
    for (path, perms) in group_permissions {
        for (group, perm_entry) in perms {
            group_resources.entry(group).or_insert_with(|| (FxHashSet::default(), perm_entry)).0.insert(path);
        }
    }

    // 1. Determine 'potentially_conflicting_groups_sets'
    let mut unique_sets: FxHashSet<Vec<&G>> = FxHashSet::default();

    // Collect all unique group sets, ignoring single-member groups
    for groups in groups_by_user.values() {
        if groups.len() > 1 {
            let mut group_ref_set = groups.iter().collect::<Vec<_>>();
            group_ref_set.sort();
            unique_sets.insert(group_ref_set);
        }
    }

    // Convert to a Vec for sorting
    let mut sorted_sets: Vec<_> = unique_sets.into_iter().collect();
    // Sort by length
    sorted_sets.sort_by_key(|s| s.len());

    //TODO: optimizations for less checks. Prefix memoization or something.
    // 2. For each resource, find permissions for Read, Write, and Execute
    let mut conflicting_perms: Vec<Vec<PermissionEntry<U, G>>> = Vec::new();
    for groupset in sorted_sets{
        let mut resources = FxHashSet::default();
        for group in groupset.iter(){
            resources.extend(group_resources.get(group).unwrap().0.iter().cloned());
        }
        for resource in resources{
            let mut read_perms = Vec::new();
            let mut write_perms = Vec::new();
            let mut execute_perms = Vec::new();
            for group in groupset.iter(){
                if let Some(perm) = find_perm_user_and_group(&group_permissions, &resource, group, &Permission::Read){
                    read_perms.push(perm);
                }
                if let Some(perm) = find_perm_user_and_group(&group_permissions, &resource, group, &Permission::Write){
                    write_perms.push(perm);
                }
                if let Some(perm) = find_perm_user_and_group(&group_permissions, &resource, group, &Permission::Execute){
                    execute_perms.push(perm);
                }
            }
            if has_mode_conflicts(&read_perms){
                conflicting_perms.push(read_perms.into_iter().cloned().collect());
            }
            if has_mode_conflicts(&write_perms){
                conflicting_perms.push(write_perms.into_iter().cloned().collect());
            }
            if has_mode_conflicts(&execute_perms){
                conflicting_perms.push(execute_perms.into_iter().cloned().collect());
            }
        }
    }
    // 3. Check for conflicts among the permissions
    if conflicting_perms.is_empty() {
        Ok(())
    } else {
        Err(conflicting_perms)
    }
}

fn has_mode_conflicts<U: Eq + Hash + Clone, G: Eq + Hash + Clone + Ord>(read_perms: &[&PermissionEntry<U, G>]) -> bool {
    //must all be allow or deny, not mixed.
    let mut found_allow = false;
    let mut found_deny = false;
    for entry in read_perms {
        if entry.permission.mode == PermissionMode::Allow {
            found_allow = true;
        } else {
            found_deny = true;
        }
        if found_allow && found_deny {
            return true;
        }
    }
    false
}
