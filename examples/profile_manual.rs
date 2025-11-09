// Manual profiling - instrument the hot path
use permitheus::{
    ConflictResolution, Entity, PermissionEntry, Permission, PermissionsInfo, PermissionMode,
    Permissions, PermissionsManager, ResourcePath, UserGroupRelation,
};
use std::time::Instant;

fn create_scenario() -> (
    Vec<PermissionEntry<u32, u32>>,
    Vec<UserGroupRelation<u32, u32>>,
) {
    let mut entries = Vec::new();
    let mut groups = Vec::new();

    // Realistic scenario
    for group_id in 0..10 {
        entries.push(PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, None),
            ResourcePath::new(&format!("/team{}", group_id)),
            0,
            Some(group_id),
            Entity::Group(group_id),
        ));
        entries.push(PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
            ResourcePath::new(&format!("/team{}/projects", group_id)),
            0,
            Some(group_id),
            Entity::Group(group_id),
        ));
    }

    // 50 users in 2-3 groups each
    for user_id in 1..51 {
        groups.push(UserGroupRelation::new(user_id, user_id % 10));
        if user_id % 2 == 0 {
            groups.push(UserGroupRelation::new(user_id, (user_id + 1) % 10));
        }
        if user_id % 3 == 0 {
            groups.push(UserGroupRelation::new(user_id, (user_id + 2) % 10));
        }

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
    let (entries, groups) = create_scenario();

    println!("=== Dataset Statistics ===");
    println!("Total entries: {}", entries.len());
    println!("Total group relations: {}", groups.len());
    println!("User entries: {}", entries.iter().filter(|e| matches!(e.grantee, Entity::User(_))).count());
    println!("Group entries: {}", entries.iter().filter(|e| matches!(e.grantee, Entity::Group(_))).count());
    println!("Public entries: {}", entries.iter().filter(|e| matches!(e.grantee, Entity::Public)).count());
    println!();

    let pm = PermissionsManager::new(entries, groups, ConflictResolution::DenyWins);

    let iterations = 500_000;

    println!("=== Profiling Different Access Patterns ===");
    println!("Running {} iterations per test...\n", iterations);

    // Test 1: Direct user permission (shallow lookup)
    {
        let path = ResourcePath::new("/users/user5/file.txt");
        let start = Instant::now();
        for _ in 0..iterations {
            let result = pm.request_allowed(&path, Some(&5), None, &Permission::Read);
            std::hint::black_box(result);
        }
        let elapsed = start.elapsed();
        println!("1. Direct user permission (hit in hash, walk up 2 levels):");
        println!("   Total: {:?}, Per check: {:?}", elapsed, elapsed / iterations);
        println!();
    }

    // Test 2: Group permission (needs group lookup + tree walk)
    {
        let path = ResourcePath::new("/team3/projects/file.txt");
        let start = Instant::now();
        for _ in 0..iterations {
            let result = pm.request_allowed(&path, Some(&13), None, &Permission::Read);
            std::hint::black_box(result);
        }
        let elapsed = start.elapsed();
        println!("2. Group permission (hash lookup users groups, check group perms, walk up):");
        println!("   Total: {:?}, Per check: {:?}", elapsed, elapsed / iterations);
        println!();
    }

    // Test 3: Multiple groups (user in 2-3 groups)
    {
        let path = ResourcePath::new("/team6/projects/file.txt");
        let start = Instant::now();
        for _ in 0..iterations {
            // User 6 is in groups 6, 7, 8 (3 groups)
            let result = pm.request_allowed(&path, Some(&6), None, &Permission::Read);
            std::hint::black_box(result);
        }
        let elapsed = start.elapsed();
        println!("3. User in 3 groups (more group lookups):");
        println!("   Total: {:?}, Per check: {:?}", elapsed, elapsed / iterations);
        println!();
    }

    // Test 4: Public permission
    {
        let path = ResourcePath::new("/public/readme.txt");
        let start = Instant::now();
        for _ in 0..iterations {
            let result = pm.request_allowed(&path, None, None, &Permission::Read);
            std::hint::black_box(result);
        }
        let elapsed = start.elapsed();
        println!("4. Public permission (no user lookup, just public tree walk):");
        println!("   Total: {:?}, Per check: {:?}", elapsed, elapsed / iterations);
        println!();
    }

    // Test 5: Not found (worst case - walks to root finding nothing)
    {
        let path = ResourcePath::new("/nonexistent/very/deep/path/that/does/not/exist");
        let start = Instant::now();
        for _ in 0..iterations {
            let result = pm.request_allowed(&path, Some(&25), None, &Permission::Read);
            std::hint::black_box(result);
        }
        let elapsed = start.elapsed();
        println!("5. Not found - worst case (walks entire tree to root):");
        println!("   Total: {:?}, Per check: {:?}", elapsed, elapsed / iterations);
        println!();
    }

    // Test 6: Path creation overhead
    {
        let start = Instant::now();
        for _ in 0..iterations {
            let path = ResourcePath::new("/team5/projects/deep/nested/path/file.txt");
            std::hint::black_box(path);
        }
        let elapsed = start.elapsed();
        println!("6. ResourcePath creation (normalization overhead):");
        println!("   Total: {:?}, Per creation: {:?}", elapsed, elapsed / iterations);
        println!();
    }

    // Test 7: Cache effectiveness - repeat same checks
    {
        let path = ResourcePath::new("/team5/projects/deep/file.txt");
        let start = Instant::now();
        for _ in 0..iterations {
            let result = pm.request_allowed(&path, Some(&15), None, &Permission::Read);
            std::hint::black_box(result);
        }
        let elapsed = start.elapsed();
        println!("7. Cached lookups (same path repeated):");
        println!("   Total: {:?}, Per check: {:?}", elapsed, elapsed / iterations);
        println!("   Expected: ~100-200ns per check (all cache hits after first)");
        println!();
    }

    println!("=== Analysis ===");
    println!("Look for:");
    println!("- Which operations are slowest?");
    println!("- Is group lookup expensive?");
    println!("- Is tree walking expensive?");
    println!("- Is path creation a significant overhead?");
    println!("- How much faster are cached lookups (test 7)?");
    println!();
    println!("Cache: LRU with 1000 entries, cleared on any permission/group change");
}
