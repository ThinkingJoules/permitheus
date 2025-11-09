// Simple benchmark for profiling - focuses on the hot path
use permitheus::{
    ConflictResolution, Entity, PermissionEntry, Permission, PermissionsInfo, PermissionMode,
    Permissions, PermissionsManager, ResourcePath, UserGroupRelation,
};

fn create_realistic_scenario() -> (
    Vec<PermissionEntry<u32, u32>>,
    Vec<UserGroupRelation<u32, u32>>,
) {
    let mut entries = Vec::new();
    let mut groups = Vec::new();

    // Create a realistic hierarchy like a file system
    // 10 groups representing teams/departments
    for group_id in 0..10 {
        // Each group has permissions at various depths
        entries.push(PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, None),
            ResourcePath::new(&format!("/team{}", group_id)),
            0,
            Some(group_id),
            Entity::Group(group_id),
        ));

        // Some deeper paths
        entries.push(PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
            ResourcePath::new(&format!("/team{}/projects", group_id)),
            0,
            Some(group_id),
            Entity::Group(group_id),
        ));

        entries.push(PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Deny, Permissions::neww(), None, None),
            ResourcePath::new(&format!("/team{}/projects/secret", group_id)),
            0,
            Some(group_id),
            Entity::Group(group_id),
        ));
    }

    // 50 users, each in 2-3 groups
    for user_id in 1..51 {
        groups.push(UserGroupRelation::new(user_id, user_id % 10));
        if user_id % 2 == 0 {
            groups.push(UserGroupRelation::new(user_id, (user_id + 1) % 10));
        }
        if user_id % 3 == 0 {
            groups.push(UserGroupRelation::new(user_id, (user_id + 2) % 10));
        }

        // Some users have direct permissions
        if user_id % 5 == 0 {
            entries.push(PermissionEntry::new(
                PermissionsInfo::new(PermissionMode::Allow, Permissions::newrwx(), None, None),
                ResourcePath::new(&format!("/users/user{}", user_id)),
                user_id,
                None,
                Entity::User(user_id),
            ));
        }
    }

    // Public permissions
    entries.push(PermissionEntry::new(
        PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
        ResourcePath::new("/public"),
        0,
        None,
        Entity::Public,
    ));

    (entries, groups)
}

fn main() {
    let (entries, groups) = create_realistic_scenario();
    let pm = PermissionsManager::new(entries, groups, ConflictResolution::DenyWins);

    // Hot path: permission checks
    // This is what we'll profile
    let test_cases = vec![
        // User permission (should hit user hash, walk up tree)
        ("/users/user5/documents/file.txt", Some(5u32), Permission::Read),
        // Group permission (should check multiple groups, walk up tree)
        ("/team3/projects/code/main.rs", Some(13), Permission::Write),
        // Public permission
        ("/public/readme.txt", None, Permission::Read),
        // Deep path that doesn't exist (worst case - walks all the way to root)
        ("/nonexistent/very/deep/path/file", Some(25), Permission::Read),
        // Inherited permission (permission at /team5, checking /team5/projects/secret/file)
        ("/team5/projects/secret/classified.txt", Some(15), Permission::Write),
    ];

    println!("Starting profiling run - executing 1,000,000 permission checks...");
    let start = std::time::Instant::now();

    // Run many iterations so profiler can get good data
    for _ in 0..200_000 {
        for (path, user, perm) in &test_cases {
            let result = pm.request_allowed(
                &ResourcePath::new(path),
                user.as_ref(),
                None,
                perm,
            );
            // Use the result so it doesn't get optimized away
            std::hint::black_box(result);
        }
    }

    let elapsed = start.elapsed();
    println!("Completed in {:?}", elapsed);
    println!("Average per check: {:?}", elapsed / (200_000 * test_cases.len() as u32));
}
