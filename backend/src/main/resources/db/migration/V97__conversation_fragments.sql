-- #345: how many IP fragments a conversation's packets arrived in; null when none were fragmented.
ALTER TABLE conversations ADD COLUMN fragmented_packets integer;
