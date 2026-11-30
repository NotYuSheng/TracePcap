-- #464: the VLAN a conversation's frames were tagged with (the 802.1ad outer tag when there is one,
-- else the 802.1Q tag). Null when untagged, as captures on an access port always are, and for a flow
-- seen on more than one VLAN.
ALTER TABLE conversations ADD COLUMN vlan_id integer;
