use rustc_hash::FxHashMap;

use crate::group::check_logical_consistency;
use crate::{PermissionEntry, PermissionsManager, ResourcePath};

use std::hash::Hash;
use std::fmt::Debug;



impl<U, G> PermissionsManager<U, G>
where
    U: Hash + Eq + Clone + Debug,
    G: Hash + Eq + Clone + Debug + Ord,
{
    pub fn resource_deleted(&mut self, resource: &ResourcePath) -> Vec<PermissionEntry<U, G>> {
        //since a resource might be directory, we need to remove all children as well.
        //in theory we just delete all entries that 'start_with' the resource path.
        let mut removed = Vec::new();
        let pub_keys: Vec<_> = self.public_permissions.keys().filter(|f| f.is_within(resource)).cloned().collect();
        for key in pub_keys {
            self.public_permissions.remove(&key).map(|f|removed.push(f));
        }
        let user_keys: Vec<_> = self.user_permissions.keys().filter(|f| f.is_within(resource)).cloned().collect();
        for key in user_keys {
            if let Some(mut h) = self.user_permissions.remove(&key) {
                h.drain().for_each(|(_,v)|removed.push(v));
            }
        }
        let group_keys: Vec<_> = self.group_permissions.keys().filter(|f| f.is_within(resource)).cloned().collect();
        for key in group_keys {
            if let Some(mut h) = self.group_permissions.remove(&key) {
                h.drain().for_each(|(_,v)|removed.push(v));
            }
        }
        removed
    }
    pub fn resource_moved(&mut self,src: &ResourcePath, dst: &ResourcePath)-> Result<Vec<PermissionEntry<U, G>>, Vec<Vec<PermissionEntry<U, G>>>>{
        //we need to find all resources within the given path and move them to the new path.
        //we can't just change the key, we need to remove and reinsert, since the path is on the entry as well.

        //we could just return a vec of (entry_id, new_path) and let the caller decide what to do with them.
        let mut moved = Vec::new();

        //first we need to gather up all the changes to some test data.
        //this is basically a dry run of the changes.
        //then we run the consistency check, since moving things can create conflicts.

        let mut test_pub = self.public_permissions.clone();
        let mut test_user = self.user_permissions.clone();
        let mut test_group = self.group_permissions.clone();

        let pub_keys: Vec<_> = test_pub.keys().filter(|f| f.is_within(src)).cloned().collect();
        for key in pub_keys {
            let mut entry = test_pub.remove(&key).unwrap();
            let new_path = key.remainder(src).prepend(dst);
            entry.path = new_path.clone();
            moved.push(entry.clone());
            test_pub.insert(new_path, entry);
        }
        let user_keys: Vec<_> = test_user.keys().filter(|f| f.is_within(src)).cloned().collect();
        for key in user_keys {
            let mut users = test_user.remove(&key).unwrap();
            for (user, mut entry) in users.drain() {
                let new_path = key.remainder(src).prepend(dst);
                entry.path = new_path.clone();
                moved.push(entry.clone());
                test_user.entry(new_path).or_insert_with(|| FxHashMap::default()).insert(user,entry);
            }
        }

        let group_keys: Vec<_> = test_group.keys().filter(|f| f.is_within(src)).cloned().collect();
        for key in group_keys {
            let mut groups = test_group.remove(&key).unwrap();
            for (group, mut entry) in groups.drain() {
                let new_path = key.remainder(src).prepend(dst);
                entry.path = new_path.clone();
                moved.push(entry.clone());
                test_group.entry(new_path).or_insert_with(|| FxHashMap::default()).insert(group,entry);
            }
        }
        //now we have a test data, we can run the consistency check.
        match check_logical_consistency(&test_group, &self.groups_by_user) {
            Ok(_) => {
                //we can now apply the changes.
                self.public_permissions = test_pub;
                self.user_permissions = test_user;
                self.group_permissions = test_group;
                Ok(moved)
            },
            Err(e) => {
                //we need to revert the changes and return an error.
                return Err(e);
            }
        }
    }
}