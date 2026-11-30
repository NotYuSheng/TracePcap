-- #464: the 802.1Q VLAN a conversation's frames were tagged with (the outer tag); null when untagged,
-- as captures on an access port always are.
ALTER TABLE conversations ADD COLUMN vlan_id integer;
