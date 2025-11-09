#[cfg(feature = "serde")]
mod serde_tests {
    use permitheus::*;

    #[test]
    fn test_dump_and_restore() {
        // Create a manager with some data
        let entry1 = PermissionEntry::new(
            PermissionsInfo::new(
                PermissionMode::Allow,
                Permissions::newrwx(),
                None,
                Some(Permissions::newrw()),
            ),
            ResourcePath::new("/documents"),
            "admin",
            None,
            Entity::User("alice"),
        );

        let entry2 = PermissionEntry::new(
            PermissionsInfo::new(
                PermissionMode::Allow,
                Permissions::newr(),
                None,
                None,
            ),
            ResourcePath::new("/public"),
            "admin",
            Some("editors"),
            Entity::Group("editors"),
        );

        let groups = vec![
            UserGroupRelation::new("alice", "editors"),
            UserGroupRelation::new("bob", "editors"),
        ];

        let manager: PermissionsManager<&str, &str> =
            PermissionsManager::new(vec![entry1, entry2], groups, ConflictResolution::DenyWins);

        // Dump the state
        let (entries, group_relations, policy) = manager.dump();

        // Verify we got the right number of entries and groups
        assert_eq!(entries.len(), 2);
        assert_eq!(group_relations.len(), 2);
        assert_eq!(policy, ConflictResolution::DenyWins);

        // Restore from dump
        let restored = PermissionsManager::new(entries, group_relations, policy);

        // Verify permissions work the same
        assert!(restored
            .request_allowed(
                &ResourcePath::new("/documents/file.txt"),
                Some(&"alice"),
                None,
                &Permission::Read
            )
            .is_allowed());

        assert!(restored
            .request_allowed(&ResourcePath::new("/public"), Some(&"bob"), None, &Permission::Read)
            .is_allowed());
    }

    #[test]
    fn test_json_serialization_roundtrip() {
        use serde_json;

        let entry = PermissionEntry::new(
            PermissionsInfo::new(
                PermissionMode::Allow,
                Permissions::newrw(),
                None,
                None,
            ),
            ResourcePath::new("/test"),
            "system".to_string(),
            None,
            Entity::User("user1".to_string()),
        );

        let groups = vec![UserGroupRelation::new(
            "user1".to_string(),
            "group1".to_string(),
        )];

        let manager = PermissionsManager::new(
            vec![entry],
            groups,
            ConflictResolution::AllowWins,
        );

        // Dump and serialize
        let dump = manager.dump();
        let json = serde_json::to_string(&dump).expect("Failed to serialize");

        // Deserialize and restore
        let (entries, group_relations, policy): (
            Vec<PermissionEntry<String, String>>,
            Vec<UserGroupRelation<String, String>>,
            ConflictResolution,
        ) = serde_json::from_str(&json).expect("Failed to deserialize");

        let restored = PermissionsManager::new(entries, group_relations, policy);

        // Verify it works
        assert!(restored
            .request_allowed(
                &ResourcePath::new("/test/file"),
                Some(&"user1".to_string()),
                None,
                &Permission::Write
            )
            .is_allowed());
    }

    #[test]
    fn test_serialize_permission_result() {
        use serde_json;

        let result = PermissionResult::<String, String>::Allowed;
        let json = serde_json::to_string(&result).unwrap();
        let deserialized: PermissionResult<String, String> =
            serde_json::from_str(&json).unwrap();
        assert_eq!(result, deserialized);

        let result = PermissionResult::<String, String>::NotFound;
        let json = serde_json::to_string(&result).unwrap();
        let deserialized: PermissionResult<String, String> =
            serde_json::from_str(&json).unwrap();
        assert_eq!(result, deserialized);
    }

    #[test]
    fn test_serialize_errors() {
        use serde_json;

        let error = AddEntryError::GrantorLacksPermission;
        let json = serde_json::to_string(&error).unwrap();
        let deserialized: AddEntryError = serde_json::from_str(&json).unwrap();
        assert_eq!(error, deserialized);

        let error = RemoveEntryError::NotAuthorized;
        let json = serde_json::to_string(&error).unwrap();
        let deserialized: RemoveEntryError = serde_json::from_str(&json).unwrap();
        assert_eq!(error, deserialized);
    }
}
