-- The spanning-tree root a BPDU names (#1463), as priority/extension/MAC. Link announcements gain
-- protocol STP: a bridge sending BPDUs, kept per VLAN (native_vlan) for per-VLAN spanning tree.
-- Monitor compares the root between snapshots: a new root bridge is a misconfiguration or an
-- attack (a host claiming the root to see traffic). Null for LLDP and CDP.
ALTER TABLE link_announcements ADD COLUMN stp_root VARCHAR(40);
