-- #1377: a rule change's follow-up work runs as a job on the Re-apply worker, not in the request.
-- On a 200k-conversation capture, rewriting labels and re-scoring device types took minutes.
--   REAPPLY  Re-apply: re-checks out-of-date rules (and re-scores).
--   RECHECK  a capture rule was saved: the same, on its capture.
--   RESCORE  a rule was switched on or off, or deleted: rewrites labels, re-scores device types.
--   RELABEL  a rule was renamed: rewrites labels.
ALTER TABLE rule_reapply_jobs
    ADD COLUMN kind VARCHAR(20) NOT NULL DEFAULT 'REAPPLY'
        CHECK (kind IN ('REAPPLY', 'RECHECK', 'RESCORE', 'RELABEL')),
    -- A follow-up job's captures. A restart runs it again from these: nothing else would, since
    -- a rule switched off or deleted leaves no rule out of date for Re-apply to find.
    ADD COLUMN file_ids UUID[],
    -- A RECHECK job's saved rules: only they are checked, not the capture's other stale rules.
    ADD COLUMN rule_ids UUID[];
