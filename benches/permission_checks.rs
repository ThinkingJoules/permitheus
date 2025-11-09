use criterion::{criterion_group, criterion_main, Criterion};
use permitheus::{
    ConflictResolution, Entity, Permission, PermissionEntry, PermissionMode, Permissions,
    PermissionsInfo, PermissionsManager, ResourcePath, UserGroupRelation,
};
use std::hint::black_box;

fn create_large_permission_set() -> (
    Vec<PermissionEntry<u32, u32>>,
    Vec<UserGroupRelation<u32, u32>>,
) {
    let mut entries = Vec::new();
    let mut groups = Vec::new();

    // Create 10 groups
    for group_id in 0..10 {
        // Create permissions for each group at various depths
        for depth in 0..5 {
            let path = format!("/group{}/depth{}", group_id, depth);
            entries.push(PermissionEntry::new(
                PermissionsInfo::new(
                    PermissionMode::Allow,
                    Permissions::newrw(),
                    None,
                    Some(Permissions::newr()),
                ),
                ResourcePath::new(&path),
                0, // admin user
                Some(group_id),
                Entity::Group(group_id),
            ));
        }
    }

    // Create 100 users, each belonging to 2-3 groups
    for user_id in 1..101 {
        groups.push(UserGroupRelation::new(user_id, user_id % 10));
        if user_id % 2 == 0 {
            groups.push(UserGroupRelation::new(user_id, (user_id + 1) % 10));
        }
        if user_id % 3 == 0 {
            groups.push(UserGroupRelation::new(user_id, (user_id + 2) % 10));
        }
    }

    // Add some user-specific permissions
    for user_id in 1..101 {
        if user_id % 5 == 0 {
            entries.push(PermissionEntry::new(
                PermissionsInfo::new(PermissionMode::Allow, Permissions::newrwx(), None, None),
                ResourcePath::new(&format!("/user{}/personal", user_id)),
                user_id,
                None,
                Entity::User(user_id),
            ));
        }
    }

    // Add some public permissions
    for i in 0..10 {
        entries.push(PermissionEntry::new(
            PermissionsInfo::new(PermissionMode::Allow, Permissions::newr(), None, None),
            ResourcePath::new(&format!("/public/{}", i)),
            0,
            None,
            Entity::Public,
        ));
    }

    (entries, groups)
}

fn bench_request_allowed_user_permission(c: &mut Criterion) {
    let (entries, groups) = create_large_permission_set();
    let pm = PermissionsManager::new(entries, groups, ConflictResolution::DenyWins);

    c.bench_function("request_allowed: user direct permission", |b| {
        b.iter(|| {
            pm.request_allowed(
                black_box(&ResourcePath::new("/user5/personal")),
                black_box(Some(&5)),
                black_box(None),
                black_box(&Permission::Read),
            )
        })
    });
}

fn bench_request_allowed_group_permission(c: &mut Criterion) {
    let (entries, groups) = create_large_permission_set();
    let pm = PermissionsManager::new(entries, groups, ConflictResolution::DenyWins);

    c.bench_function("request_allowed: group permission", |b| {
        b.iter(|| {
            pm.request_allowed(
                black_box(&ResourcePath::new("/group3/depth2/file.txt")),
                black_box(Some(&13)), // User 13 is in group 3
                black_box(None),
                black_box(&Permission::Read),
            )
        })
    });
}

fn bench_request_allowed_public_permission(c: &mut Criterion) {
    let (entries, groups) = create_large_permission_set();
    let pm = PermissionsManager::new(entries, groups, ConflictResolution::DenyWins);

    c.bench_function("request_allowed: public permission", |b| {
        b.iter(|| {
            pm.request_allowed(
                black_box(&ResourcePath::new("/public/5")),
                black_box(None),
                black_box(None),
                black_box(&Permission::Read),
            )
        })
    });
}

fn bench_request_allowed_not_found(c: &mut Criterion) {
    let (entries, groups) = create_large_permission_set();
    let pm = PermissionsManager::new(entries, groups, ConflictResolution::DenyWins);

    c.bench_function("request_allowed: not found (deep path)", |b| {
        b.iter(|| {
            pm.request_allowed(
                black_box(&ResourcePath::new(
                    "/nonexistent/very/deep/path/that/does/not/exist",
                )),
                black_box(Some(&50)),
                black_box(None),
                black_box(&Permission::Read),
            )
        })
    });
}

fn bench_request_allowed_with_conflict(c: &mut Criterion) {
    // Create a scenario with conflicts
    let mut entries = Vec::new();
    let mut groups = Vec::new();

    // Group 0 allows
    entries.push(PermissionEntry::new(
        PermissionsInfo::new(PermissionMode::Allow, Permissions::newrw(), None, None),
        ResourcePath::new("/conflict"),
        0,
        Some(0),
        Entity::Group(0),
    ));

    // Group 1 denies write
    entries.push(PermissionEntry::new(
        PermissionsInfo::new(PermissionMode::Deny, Permissions::neww(), None, None),
        ResourcePath::new("/conflict"),
        0,
        Some(1),
        Entity::Group(1),
    ));

    // User 1 is in both groups (conflict)
    groups.push(UserGroupRelation::new(1, 0));
    groups.push(UserGroupRelation::new(1, 1));

    let pm_deny_wins = PermissionsManager::new(
        entries.clone(),
        groups.clone(),
        ConflictResolution::DenyWins,
    );
    let pm_allow_wins = PermissionsManager::new(entries, groups, ConflictResolution::AllowWins);

    c.bench_function("request_allowed: conflict (DenyWins)", |b| {
        b.iter(|| {
            pm_deny_wins.request_allowed(
                black_box(&ResourcePath::new("/conflict")),
                black_box(Some(&1)),
                black_box(None),
                black_box(&Permission::Write),
            )
        })
    });

    c.bench_function("request_allowed: conflict (AllowWins)", |b| {
        b.iter(|| {
            pm_allow_wins.request_allowed(
                black_box(&ResourcePath::new("/conflict")),
                black_box(Some(&1)),
                black_box(None),
                black_box(&Permission::Write),
            )
        })
    });
}

fn bench_list_user_permissions(c: &mut Criterion) {
    let (entries, groups) = create_large_permission_set();
    let pm = PermissionsManager::new(entries, groups, ConflictResolution::DenyWins);

    c.bench_function("list_user_permissions: user with 3 groups", |b| {
        b.iter(|| {
            let _perms: Vec<_> = pm.list_user_permissions(black_box(&6)).collect();
        })
    });
}

criterion_group!(
    benches,
    bench_request_allowed_user_permission,
    bench_request_allowed_group_permission,
    bench_request_allowed_public_permission,
    bench_request_allowed_not_found,
    bench_request_allowed_with_conflict,
    bench_list_user_permissions,
);
criterion_main!(benches);
