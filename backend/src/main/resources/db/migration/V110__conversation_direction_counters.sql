-- Directional counters on each conversation (#427), NetFlow/IPFIX biflow style: packets sent each
-- way (bytes each way are already kept), and the duration stored so the list can sort by it. Before
-- this, "sort by duration" sorted by start time, since the duration was only computed.
ALTER TABLE conversations
    ADD COLUMN packets_src_to_dst BIGINT,
    ADD COLUMN packets_dst_to_src BIGINT,
    ADD COLUMN duration_ms BIGINT;

-- Existing captures: the duration can be worked out; packets each way can't (null = unknown).
UPDATE conversations
   SET duration_ms = (EXTRACT(EPOCH FROM (end_time - start_time)) * 1000)::BIGINT
 WHERE start_time IS NOT NULL AND end_time IS NOT NULL;
