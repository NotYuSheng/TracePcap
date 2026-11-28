-- #1377: switching a rule on or off, renaming it or deleting it re-scores the device-type votes
-- of every capture it matched. On a 200k-host capture that took minutes inside the request, so it
-- now runs as a job on the Re-apply worker. REAPPLY re-checks out-of-date rules (and re-scores);
-- RESCORE only re-scores the rules' current votes.
ALTER TABLE rule_reapply_jobs
    ADD COLUMN kind VARCHAR(20) NOT NULL DEFAULT 'REAPPLY' CHECK (kind IN ('REAPPLY', 'RESCORE'));
