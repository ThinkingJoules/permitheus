# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Optional Serde Support**: Enable the `serde` feature for automatic serialization/deserialization
  - All core types support serde when feature is enabled
  - `dump()` method exports complete permission state for easy persistence
  - Works with any serde format (JSON, CBOR, Bincode, etc.)
  - Proper generic bounds for user/group types
- **LRU Cache**: Automatic caching of permission checks (1000 entry limit)
  - 16-83x performance improvement
  - Transparent operation - automatically cleared on any permission/group change
  - Configurable size via `PermissionsManager::new()`
- **Conflict Resolution Policies**: Three strategies for handling group permission conflicts
  - `ConflictResolution::DenyWins` - Most secure (default)
  - `ConflictResolution::AllowWins` - Most permissive
  - `ConflictResolution::ConflictDenies` - Fail-safe approach
- **PermissionResult Enum**: Rich return type for permission checks
  - `Allowed` - Permission granted
  - `Denied` - Permission denied
  - `NotFound` - No permission entry exists
  - `Conflict` - Conflict detected and resolved (includes audit data)
- **Helper Methods**: Convenience methods for common operations
  - `is_allowed()` - Check if result allows access
  - `is_conflict()` - Check if conflict occurred
  - `is_not_found()` - Check if no permission found
  - `user_can_access()` - Simple boolean check for user access
- **Type-Safe Errors**: Proper error enums for all operations
  - `AddEntryError::GrantorLacksPermission`
  - `RemoveEntryError::EntryNotFound`
  - `RemoveEntryError::NotAuthorized`
- **Iterator API**: Zero-copy iterator for listing user permissions
  - `list_user_permissions()` - Returns `impl Iterator` over permission entries
- **Comprehensive Documentation**: Full rustdoc and README with examples
- **Benchmarks**: Performance benchmarking suite in `examples/`
- **Tests**: 18 integration tests covering all major functionality

### Changed
- **BREAKING**: `PermissionsManager::new()` now requires `ConflictResolution` parameter
- **BREAKING**: `request_allowed()` returns `PermissionResult<U,G>` instead of `Option<bool>`
- **BREAKING**: `add_entry()` returns `Result<Option<PermissionEntry>, AddEntryError>` instead of `Result<..., Option<Vec<Vec<...>>>>`
- **BREAKING**: `remove_entry()` returns `Result<PermissionEntry, RemoveEntryError>` instead of `Result<Option<...>, ()>`
- **BREAKING**: `add_user_to_group()` returns `bool` instead of `Result<bool, Vec<Vec<...>>>`
- **BREAKING**: Renamed `ConflictResolution::TreatAsNotFound` to `ConflictResolution::ConflictDenies`
- Removed proactive conflict checking - conflicts now allowed and handled at runtime
- Simplified group management - no longer panics on conflicts during initialization

### Fixed
- Removed `unimplemented!()` panic at line 302 - conflicts are now handled gracefully
- Fixed inconsistent error handling throughout the API
- Removed unused `check_logical_consistency` panic in `add_user_to_group()`

### Performance
- **16.7x faster** direct user permission checks (718ns → 43ns)
- **17.6x faster** group permission checks (774ns → 44ns)
- **83x faster** deep path misses (4,160ns → 50ns)
- **Throughput**: 20-25 million cached checks/second, 1.3 million uncached checks/second

## [0.1.0] - 2024-02-12

### Added
- Initial implementation of hierarchical permission system
- User, Group, and Public permission tiers
- Permission inheritance from parent paths
- Delegation with shareable permission constraints
- Group membership management
- Resource move and delete operations
- Basic permission checking

### Known Issues
- Panics on group permission conflicts
- Inconsistent error types (`Result<..., ()>`, `Result<..., Option<Vec<Vec<...>>>>`)
- No caching - all checks walk the tree
- `unimplemented!()` in conflict handling code

---

[Unreleased]: https://github.com/yourusername/permitheus/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/yourusername/permitheus/releases/tag/v0.1.0
