This is for a hierarchial file system like path, where deeper paths inherit from their parents if not explicitly set for that particular path.

We have 'users' and 'public' permissions as the most straightforward way to do permissions.

# Groups
I have coded in 'groups' as well, but this indirection can become ambiguous. I have created helper functions that will check for logical consistency of the entire set of permissions and resources. If properly checked, groups can work, but the application design should provide information as to why an change fails. This also brings up the issue of 'share as user' vs 'share as group'. If you share as group, the permission entry you add can be deleted by anyone in the group.

Long story short, groups can become a mess if the file structure is not properly aligned to how it should be shared. It devolves back to user based sharing if groups and resources are not managed well. Groups are best used when you have simple roles and lots of users that will share similar resources.

## Management
There are provided functions for 'add_user_to_group', 'add_entry', and 'remove_entry' that will properly follow the groups to ensure that they stay logically consistent. Because of this, if you run the main 'request_allowed' function, and it finds a conflicting answer, the system will panic.

# Persistence
For simplicity of this lib it does not do anything with persistence. There is an optional entry_id field for the entires. This system assumes that you cannot mutate the entries internally, so it returns any 'modified' entry that was removed from the system during 'add_entry'.

# Resource Management
Since this system cannot know the actual resources, I have provided some common operations for dealing with synchronizing this system with the main application. I have covered the basics that will help with deleting a resource (if a dir it will recursively delete all stored permissions below it), as well as moving a resource *along with* all the permissions.

If you are moving a resource this lib assumes you want to keep any specific permission entries and then just combine these with the target location. If the resource is a dir, then it will recursively move the structure to the new location.

In short moving a resource will preserve the permissions at and below, and it will combine permissions for anything already existing in the target, and inherit based on the new target path resolution.