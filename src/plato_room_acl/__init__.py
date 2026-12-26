"""Room ACL — access control lists for rooms with role-based permissions.
Part of the PLATO framework."""
from .acl import ACLEntry, AuditEntry, Permission, Role, RoomACL

# The class in `acl.py` is spelled `RoomACL`; keep `RoomAcl` as an alias for
# the name this package originally advertised.
RoomAcl = RoomACL

__version__ = "0.1.0"
__all__ = [
    "ACLEntry",
    "AuditEntry",
    "Permission",
    "Role",
    "RoomACL",
    "RoomAcl",
]
