
use crate::{not_expired, PermissionEntry, Permission, PermissionsManager, ResourcePath};
use std::hash::Hash;
use std::fmt::Debug;

impl<U, G> PermissionsManager<U, G>
where
    U: Hash + Eq + Clone + Debug,
    G: Hash + Eq + Clone + Debug + Ord,
{
    ///The main call to *find* the proper entry for a resource, not to check it.
    pub fn find_permissions(&self, resource: &ResourcePath, user_id: Option<&U>, specific_group:Option<&G>,request: &Permission) -> (Option<PermissionEntry<U,G>>,Option<Result<PermissionEntry<U,G>,Vec<PermissionEntry<U,G>>>>) {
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
        compare_finds(found, found_ambiguous, &mut result);
        result
    }
    pub fn find_perm_user(&self, resource: &ResourcePath, user_id: &U,request: &Permission) -> Option<PermissionEntry<U,G>> {
        let mut current_path = resource.clone();
        loop {
            if let Some(user_entry) = self.user_permissions.get(&current_path).and_then(|f|f.get(user_id)) {
                if not_expired(&user_entry.expiration()) && !user_entry.incompatible_with_request(request) {
                    return Some(user_entry.clone());
                }
            }
            if current_path.is_root() {
                break;
            }
            current_path = current_path.pop();
        }
        None
    }
    pub fn find_perm_public(&self, resource: &ResourcePath,request: &Permission) -> Option<PermissionEntry<U,G>> {
        let mut current_path = resource.clone();
        loop {
            if let Some(public_entry) = self.public_permissions.get(&current_path) {
                if not_expired(&public_entry.expiration()) && !public_entry.incompatible_with_request(request) {
                    return Some(public_entry.clone());
                }
            }
            if current_path.is_root() {
                break;
            }

            current_path = current_path.pop();
        }
        None
    }
    ///Goes all the way from the resource to the root, returning all (non-expired) entries for this user found.
    pub fn get_all_perm_user(&self, resource: &ResourcePath, user_id: &U) -> Option<Vec<PermissionEntry<U,G>>> {
        let mut current_path = resource.clone();
        let mut found = Vec::new();
        loop {
            if let Some(user_entry) = self.user_permissions.get(&current_path).and_then(|f|f.get(user_id)) {
                if not_expired(&user_entry.expiration()) {
                   found.push(user_entry.clone());
                }
            }
            if current_path.is_root() {
                break;
            }
            current_path = current_path.pop();
        }
        if found.is_empty() {
            None
        }else{
            Some(found)
        }
    }
    ///Goes all the way from the resource to the root, returning all (non-expired) entries that apply to this public request.
    pub fn get_all_perm_public(&self, resource: &ResourcePath) -> Option<Vec<PermissionEntry<U,G>>> {
        let mut current_path = resource.clone();
        let mut found = Vec::new();
        loop {
            if let Some(public_entry) = self.public_permissions.get(&current_path) {
                if not_expired(&public_entry.expiration()) {
                    found.push(public_entry.clone());

                }
            }
            if current_path.is_root() {
                break;
            }
            current_path = current_path.pop();
        }
        if found.is_empty() {
            None
        }else{
            Some(found)
        }
    }

}

fn compare_finds<U:Clone+Debug,G:Clone+Debug>(mut found: Vec<PermissionEntry<U, G>>, found_ambiguous: Option<Vec<PermissionEntry<U, G>>>, result: &mut (Option<PermissionEntry<U, G>>, Option<Result<PermissionEntry<U, G>, Vec<PermissionEntry<U, G>>>>)) {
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
}
#[cfg(test)]
mod test_super {
    use crate::{Entity, PermissionsInfo, PermissionMode, Permissions};

    use super::*;

    #[test]
    fn test_compare() {
        let mut res = (None, None);
        let answer = PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrwx(), None, None),
            ResourcePath::new("/grp_both/user_1"), "admin", None, Entity::User("1")
        );
        let found = vec![
            answer.clone(),
        ];
        //we assume user_1 is in both groups.
        let found_ambiguous = vec![
            PermissionEntry::new(
                PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
                ResourcePath::new("/grp_both"),"admin", None, Entity::Group("a")
            ),
            PermissionEntry::new(
                PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
                ResourcePath::new("/grp_both"),"admin", None, Entity::Group("b")
            )
        ];

        compare_finds(found, Some(found_ambiguous), &mut res);
        assert_eq!(res.1, Some(Ok(answer)));
    }
}
