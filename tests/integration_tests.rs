
use permitheus::{group::check_logical_consistency, ConflictResolution, Entity, PermissionEntry, Permission, PermissionsInfo, PermissionMode, Permissions, PermissionsManager, ResourcePath, UserGroupRelation};

fn clean_data() -> (Vec<PermissionEntry<&'static str,&'static str>>,Vec<UserGroupRelation<&'static str,&'static str>>) {
    let data = vec![
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrwx(), None, Some(Permissions::newrwx())),
            ResourcePath::new("/"), "admin", None, Entity::User("admin")
        ),
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
            ResourcePath::new("/public"), "admin", None, Entity::Public
        ),
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Deny, Permissions::newrwx(), None, None),
            ResourcePath::new("/public/private"), "admin", None, Entity::Public
        ),
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
            ResourcePath::new("/public/private/!private"),"admin", None, Entity::Public
        ),
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, Some(Permissions::newr())),
            ResourcePath::new("/accounting"),"admin", Some("Financials"), Entity::Group("Financials")
        ),
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, Some(Permissions::newr())),
            ResourcePath::new("/other"),"admin", Some("Other"), Entity::Group("Other")
        ),
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, Some(Permissions::newrw())),
            ResourcePath::new("/other"),"admin", None, Entity::User("b")
        ),
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Deny, Permissions::new(false,true,true), None, Some(Permissions::newrw())),
            ResourcePath::new("/other/b_read_only"),"admin", None, Entity::User("b")
        ),
    ];
    let groups = vec![
        UserGroupRelation::new("admin", "Financials"),
        UserGroupRelation::new("a", "Financials"),
        UserGroupRelation::new("b", "Financials"),
        UserGroupRelation::new("c", "Financials"),
        UserGroupRelation::new("admin", "Other"),
        UserGroupRelation::new("a", "Other"),
        UserGroupRelation::new("d", "Other"),
        UserGroupRelation::new("e", "Other"),
    ];
    (data, groups)
}

#[test]
fn test_find_pub_permissions() {
    let (data,group) = clean_data();
    let pm = PermissionsManager::new(data, group, ConflictResolution::DenyWins);
    assert_eq!(pm.find_perm_public(&ResourcePath::new("/public/public.file/"),&Permission::Read).unwrap().path,
        ResourcePath::new("/public")
    );
    assert_eq!(pm.find_perm_public(&ResourcePath::new("no/path//exists/some.file"),&Permission::Read),
        None
    );
    assert_eq!(pm.find_perm_public(&ResourcePath::new("public/private/private.file"),&Permission::Read).unwrap().path,
    ResourcePath::new("public/private")
    );
    assert_eq!(pm.find_perm_public(&ResourcePath::new("public/private//!private/public.file"),&Permission::Read).unwrap().path,
        ResourcePath::new("public/private/!private")
    );
}
#[test]
fn test_find_user_permissions() {
    let (data,group) = clean_data();
    let pm = PermissionsManager::new(data, group, ConflictResolution::DenyWins);
    assert_eq!(pm.find_perm_user(&ResourcePath::new("public/public.file"),&"admin",&Permission::Read).unwrap().path,
        ResourcePath::new("/")
    );
    assert_eq!(pm.find_perm_user(&ResourcePath::new("/other"),&"b",&Permission::Read).unwrap().path,
        ResourcePath::new("/other")
    );
    assert_eq!(pm.find_perm_user(&ResourcePath::new("/other/b_read_only"),&"b",&Permission::Write).unwrap().path,
        ResourcePath::new("/other/b_read_only")
    );
    assert_eq!(pm.find_perm_user(&ResourcePath::new("/other/b_read_only"),&"b",&Permission::Read).unwrap().path,
        ResourcePath::new("/other/")
        //we return the first allow we find that *doesn't violate any denies found*.
        //the returned entry should not be used to determine permissions for this resource outside of the specific request context.
    );
}
#[test]
fn test_get_all_public(){
    let (data,group) = clean_data();
    let pm = PermissionsManager::new(data, group, ConflictResolution::DenyWins);
    assert_eq!(pm.get_all_perm_public(&ResourcePath::new("public/public.file")).unwrap().len(),1);
    assert_eq!(pm.get_all_perm_public(&ResourcePath::new("public/private/private.file")).unwrap().len(),2);
    assert_eq!(pm.get_all_perm_public(&ResourcePath::new("public/private/!private/public.file")).unwrap().len(),3);
    assert_eq!(pm.get_all_perm_public(&ResourcePath::new("accounting")),None);
    assert_eq!(pm.get_all_perm_public(&ResourcePath::new("/other/")),None);
}
#[test]
fn test_get_all_user(){
    let (data,group) = clean_data();
    let pm = PermissionsManager::new(data, group, ConflictResolution::DenyWins);
    assert_eq!(pm.get_all_perm_user(&ResourcePath::new("public/public.file"),&"admin").unwrap().len(),1);
    assert_eq!(pm.get_all_perm_user(&ResourcePath::new("/other"),&"b").unwrap().len(),1);
    assert_eq!(pm.get_all_perm_user(&ResourcePath::new("/other/b_read_only"),&"b").unwrap().len(),2);
    assert_eq!(pm.get_all_perm_user(&ResourcePath::new("accounting"),&"admin").unwrap().len(),1);
    assert_eq!(pm.get_all_perm_user(&ResourcePath::new("/other/"),&"admin").unwrap().len(),1);
}

#[test]
fn test_group_perms() {
    let (data,group) = clean_data();
    let pm = PermissionsManager::new(data, group, ConflictResolution::DenyWins);
    assert!(pm.get_group_permissions_by_group(&ResourcePath::new("/accounting/other"), &"Other").is_none());
    assert!(pm.get_group_permissions_by_group(&ResourcePath::new("/accounting/other"), &"Financials").is_none());
    assert!(pm.get_group_permissions_by_group(&ResourcePath::new("/accounting/"), &"Financials").is_some());
}
#[test]
fn test_no_conflicts() {
    use rustc_hash::{FxHashMap, FxHashSet};

    let mut group_permissions: FxHashMap<ResourcePath, FxHashMap<u32, PermissionEntry<u32, u32>>> = FxHashMap::default();
    let mut groups_by_user: FxHashMap<u32, FxHashSet<u32>> = FxHashMap::default();

    // Setup groups and permissions
    group_permissions.insert(ResourcePath::new("/"), {
        let mut perms = FxHashMap::default();

        perms.insert(1, PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, Some(Permissions::newrw())),
            ResourcePath::new("/"),99, Some(0), Entity::Group(1)
        ));
        perms.insert(2, PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, Some(Permissions::newrwx())),
            ResourcePath::new("/"),99, Some(0), Entity::Group(2)
        ));

        perms
    });
    groups_by_user.insert(0, {
        let mut set = FxHashSet::default();
        set.insert(1);
        set.insert(2);
        set
    });

    assert!(check_logical_consistency(&group_permissions, &groups_by_user).is_ok());
}
#[test]
fn test_conflict_user_in_allow_and_deny_groups() {
    use rustc_hash::{FxHashMap, FxHashSet};

    let mut group_permissions: FxHashMap<ResourcePath, FxHashMap<u32, PermissionEntry<u32, u32>>> = FxHashMap::default();
    let mut groups_by_user: FxHashMap<u32, FxHashSet<u32>> = FxHashMap::default();

    // Setup a conflicting scenario for permissions
    group_permissions.insert(ResourcePath::new("/"), {
        let mut perms = FxHashMap::default();

        // Group 1 has allow permissions
        perms.insert(1, PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, Some(Permissions::newrw())),
            ResourcePath::new("/"), 99, Some(0), Entity::Group(1)
        ));

        // Group 2 has deny permissions, creating a potential conflict for users in both groups
        perms.insert(2, PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Deny, Permissions::newrw(), None,Some(Permissions::newrwx())),
            ResourcePath::new("/"), 99, Some(0), Entity::Group(2)
        ));

        perms
    });

    // User 0 belongs to both Group 1 and Group 2
    groups_by_user.insert(0, {
        let mut set = FxHashSet::default();
        set.insert(1); // Allow group
        set.insert(2); // Deny group
        set
    });

    // The test expects a conflict error due to overlapping allow and deny permissions for User 0
    assert!(check_logical_consistency(&group_permissions, &groups_by_user).is_err());
}
#[test]
fn test_conflict_from_inheritance() {
    use rustc_hash::{FxHashMap, FxHashSet};

    let mut group_permissions: FxHashMap<ResourcePath, FxHashMap<u32, PermissionEntry<u32, u32>>> = FxHashMap::default();
    let mut groups_by_user: FxHashMap<u32, FxHashSet<u32>> = FxHashMap::default();

    // Setup a conflicting scenario for permissions
    group_permissions.insert(ResourcePath::new("/"), {
        let mut perms = FxHashMap::default();

        // Group 1 has allow rw permissions
        perms.insert(1, PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::new(true,true,false), None, None),
            ResourcePath::new("/"), 99, Some(0), Entity::Group(1)
        ));
        // Group 2 has allow rw permissions
        perms.insert(2, PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::new(true,true,false), None, None),
            ResourcePath::new("/"), 99, Some(0), Entity::Group(2)
        ));

        perms
    });
    group_permissions.insert(ResourcePath::new("/dir"), {
        let mut perms = FxHashMap::default();
        // Group 2 deny w permissions
        perms.insert(2, PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Deny, Permissions::new(false,true,false), None, None),
            ResourcePath::new("/dir"), 99, Some(0), Entity::Group(2)
        ));
        perms
    });

    // User 0 belongs to both Group 1 and Group 2
    groups_by_user.insert(0, {
        let mut set = FxHashSet::default();
        set.insert(1); // Allow group
        set.insert(2); // Deny group
        set
    });

    // This should fail because the permissions on /dir are conflicting
    // If we evaluate the /dir resource as group 1 they can write (inherit from '/' resource)
    // But as group 2 '/' resource is denied write.
    assert!(check_logical_consistency(&group_permissions, &groups_by_user).is_err());
}
#[test]
fn test_find_group(){
    let (data,group) = clean_data();
    let pm = PermissionsManager::new(data, group, ConflictResolution::DenyWins);
    assert!(pm.find_perms_user_in_group(&ResourcePath::new("/accounting/other"),&"a").unwrap().len() == 1);
}
#[test]
fn check_perms_public(){
    let (data,group) = clean_data();
    let pm = PermissionsManager::new(data, group, ConflictResolution::DenyWins);
    assert!(pm.request_allowed(&ResourcePath::new("/public/public.file/"),None,None,&Permission::Read).is_allowed());
    assert!(pm.request_allowed(&ResourcePath::new("no/path//exists/some.file"),None,None,&Permission::Read).is_not_found());
    assert!(!pm.request_allowed(&ResourcePath::new("public/private/private.file"),None,None,&Permission::Read).is_allowed());
    assert!(pm.request_allowed(&ResourcePath::new("public/private//!private/public.file"),None,None,&Permission::Read).is_allowed());
}
#[test]
fn check_perms_user(){
    let (data,group) = clean_data();
    let pm = PermissionsManager::new(data, group, ConflictResolution::DenyWins);
    assert!(pm.request_allowed(&ResourcePath::new("public/public.file"),Some(&"admin"),None,&Permission::Read).is_allowed());
    assert!(pm.request_allowed(&ResourcePath::new("/other"),Some(&"b"),None,&Permission::Read).is_allowed());
    assert!(!pm.request_allowed(&ResourcePath::new("/other/b_read_only"),Some(&"b"),None,&Permission::Write).is_allowed());
    assert!(pm.request_allowed(&ResourcePath::new("/other/b_read_only"),Some(&"b"),None,&Permission::Read).is_allowed());
    assert!(pm.request_allowed(&ResourcePath::new("accounting"),Some(&"admin"),None,&Permission::Read).is_allowed());
    assert!(pm.request_allowed(&ResourcePath::new("/other/"),Some(&"admin"),None,&Permission::Read).is_allowed());
}
#[test]
fn check_perms_group(){
    let (data,group) = clean_data();
    let pm = PermissionsManager::new(data, group, ConflictResolution::DenyWins);
    assert!(pm.request_allowed(&ResourcePath::new("/accounting/other"),Some(&"a"),None,&Permission::Read).is_allowed());
    assert!(pm.request_allowed(&ResourcePath::new("/accounting/other"),Some(&"d"),None,&Permission::Read).is_not_found());
}
#[test]
fn test_add_and_remove_entry(){
    let (data,group) = clean_data();
    let mut pm = PermissionsManager::new(data, group, ConflictResolution::DenyWins);
    let entry = PermissionEntry::new(
        PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, Some(Permissions::newr())),
        ResourcePath::new("/other/b_read_only"), "admin", None, Entity::User("a")
    );
    assert!(pm.add_entry(entry).is_ok());

    let a_add_err = PermissionEntry::new(
        PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, None),
        ResourcePath::new("/other/b_read_only"), "a", None, Entity::User("c")
    );
    //cannot share with write, per admin's shareable setting
    assert!(pm.add_entry(a_add_err).is_err());

    let b_add_err = PermissionEntry::new(
        PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, None),
        ResourcePath::new("/other/b_read_only"), "b", Some("Financials"), Entity::User("c")
    );
    //cannot share as group, since it was not granted to 'b' as a group
    assert!(pm.add_entry(b_add_err).is_err());

    let b_add = PermissionEntry::new(
        PermissionsInfo::new(PermissionMode::Allow, Permissions::neww(), None, None),
        ResourcePath::new("/other/b_read_only"), "b", None, Entity::User("c")
    );
    //b can share to another user.
    assert!(pm.add_entry(b_add).is_ok());

    let b_add_2 = PermissionEntry::new(
        PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
        ResourcePath::new("/accounting"),"b", Some("Financials"), Entity::User("z")
    );
    //b can share to another user as group.
    assert!(pm.add_entry(b_add_2).is_ok());

    let a_add = PermissionEntry::new(
        PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
        ResourcePath::new("/other/b_read_only"), "a", None, Entity::User("c")
    );
    //assert!(pm.grantor_can_grant(&a_add));
    assert!(pm.add_entry(a_add).is_ok());

    let c_no_write = pm.request_allowed(&ResourcePath::new("/other/b_read_only"), Some(&"c"), None, &Permission::Write);
    //a_add replaces b_add, so c no longer has write on this resource.
    assert!(!c_no_write.is_allowed(),"{:?}",c_no_write);

    let c_add_err = PermissionEntry::new(
        PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
        ResourcePath::new("/other/b_read_only"), "c", None, Entity::User("x")
    );
    //cannot share with x because a has shareable = None
    assert!(pm.add_entry(c_add_err).is_err());

    let d_add = PermissionEntry::new(
        PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
        ResourcePath::new("/other"), "d", Some("Other"), Entity::User("x")
    );
    //d can share with x as group, since it was granted to 'd' as a group.
    assert!(pm.add_entry(d_add).is_ok());

    /* ---------- REMOVE ENTRY ------------*/

    //admin can remove a's grant to 'c'
    assert!(pm.remove_entry(&"admin",&ResourcePath::new("/other/b_read_only"),&Entity::User("c")).is_ok());
    //'e' cannot remove admins grant to 'b', since it was not done as a group.
    assert!(pm.remove_entry(&"e",&ResourcePath::new("/other/b_read_only"),&Entity::User("b")).is_err());
    //e can remove d's grant to 'x', since it was done as a group.
    assert!(pm.remove_entry(&"e",&ResourcePath::new("/other"),&Entity::User("x")).is_ok());
    //now we remove c from the Financials group.
    assert!(pm.remove_user_from_group(&"b",&"Financials"));
    //b cannot remove their own grant to 'z', since it was done as a group.
    assert!(pm.remove_entry(&"b",&ResourcePath::new("/accounting"),&Entity::User("z")).is_err());
    //a can remove b's grant to 'z', since it was done as a group.
    assert!(pm.remove_entry(&"a",&ResourcePath::new("/accounting"),&Entity::User("z")).is_ok());
}

// ==================== CONFLICT RESOLUTION TESTS ====================

fn setup_conflicting_groups() -> (Vec<PermissionEntry<&'static str, &'static str>>, Vec<UserGroupRelation<&'static str, &'static str>>) {
    let data = vec![
        // Group A allows read/write on /project
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, None),
            ResourcePath::new("/project"), "admin", Some("GroupA"), Entity::Group("GroupA")
        ),
        // Group B denies write on /project
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Deny, Permissions::neww(), None, None),
            ResourcePath::new("/project"), "admin", Some("GroupB"), Entity::Group("GroupB")
        ),
        // User "alice" has individual read permission
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
            ResourcePath::new("/individual"), "admin", None, Entity::User("alice")
        ),
    ];

    let groups = vec![
        // Alice is in both groups (creates conflict)
        UserGroupRelation::new("alice", "GroupA"),
        UserGroupRelation::new("alice", "GroupB"),
        // Bob is only in GroupA (no conflict)
        UserGroupRelation::new("bob", "GroupA"),
    ];

    (data, groups)
}

#[test]
fn test_conflict_deny_wins() {
    let (data, groups) = setup_conflicting_groups();
    let pm = PermissionsManager::new(data, groups, ConflictResolution::DenyWins);

    // Alice has conflict: GroupA allows write, GroupB denies write
    // With DenyWins policy, deny should win
    let result = pm.request_allowed(&ResourcePath::new("/project"), Some(&"alice"), None, &Permission::Write);

    // Should be a conflict that resolves to denied
    assert!(result.is_conflict());
    assert!(!result.is_allowed());

    // Alice should still be able to read (both groups allow read)
    let read_result = pm.request_allowed(&ResourcePath::new("/project"), Some(&"alice"), None, &Permission::Read);
    assert!(read_result.is_allowed());

    // Bob has no conflict (only in GroupA)
    let bob_result = pm.request_allowed(&ResourcePath::new("/project"), Some(&"bob"), None, &Permission::Write);
    assert!(bob_result.is_allowed());
    assert!(!bob_result.is_conflict());
}

#[test]
fn test_conflict_allow_wins() {
    let (data, groups) = setup_conflicting_groups();
    let pm = PermissionsManager::new(data, groups, ConflictResolution::AllowWins);

    // Alice has conflict: GroupA allows write, GroupB denies write
    // With AllowWins policy, allow should win
    let result = pm.request_allowed(&ResourcePath::new("/project"), Some(&"alice"), None, &Permission::Write);

    // Should be a conflict that resolves to allowed
    assert!(result.is_conflict());
    assert!(result.is_allowed());

    // Alice should be able to read
    let read_result = pm.request_allowed(&ResourcePath::new("/project"), Some(&"alice"), None, &Permission::Read);
    assert!(read_result.is_allowed());
}

#[test]
fn test_conflict_denies() {
    let (data, groups) = setup_conflicting_groups();
    let pm = PermissionsManager::new(data, groups, ConflictResolution::ConflictDenies);

    // Alice has conflict: GroupA allows write, GroupB denies write
    // With ConflictDenies policy, any conflict results in denial
    let result = pm.request_allowed(&ResourcePath::new("/project"), Some(&"alice"), None, &Permission::Write);

    // Should be a conflict that resolves to denied
    assert!(result.is_conflict());
    assert!(!result.is_allowed());

    // But alice should still have individual permission on /individual
    let individual_result = pm.request_allowed(&ResourcePath::new("/individual"), Some(&"alice"), None, &Permission::Read);
    assert!(individual_result.is_allowed());
    assert!(!individual_result.is_conflict());
}

#[test]
fn test_no_conflict_when_both_allow() {
    let data = vec![
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, None),
            ResourcePath::new("/shared"), "admin", Some("GroupA"), Entity::Group("GroupA")
        ),
        PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, None),
            ResourcePath::new("/shared"), "admin", Some("GroupB"), Entity::Group("GroupB")
        ),
    ];

    let groups = vec![
        UserGroupRelation::new("alice", "GroupA"),
        UserGroupRelation::new("alice", "GroupB"),
    ];

    let pm = PermissionsManager::new(data, groups, ConflictResolution::DenyWins);

    // Both groups allow, no conflict
    let result = pm.request_allowed(&ResourcePath::new("/shared"), Some(&"alice"), None, &Permission::Write);
    assert!(result.is_allowed());
    assert!(!result.is_conflict());
}

#[test]
fn test_list_user_permissions() {
    let (data, groups) = clean_data();
    let pm = PermissionsManager::new(data, groups, ConflictResolution::DenyWins);

    // Test listing permissions for user "b"
    let b_perms: Vec<_> = pm.list_user_permissions(&"b").collect();

    // "b" should have:
    // - Direct permissions on /other and /other/b_read_only
    // - Group permissions from Financials group on /accounting
    assert!(b_perms.len() >= 2); // At least user permissions

    // Check that we got some permissions
    assert!(b_perms.iter().any(|(path, _)| path == &&ResourcePath::new("/other")));

    // Test listing for user with no permissions
    let z_perms: Vec<_> = pm.list_user_permissions(&"z").collect();
    assert_eq!(z_perms.len(), 0);
}


