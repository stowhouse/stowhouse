-- Drops the scan_generation sequence (ADR 0042). 0019 replaced it with the
-- scan_state row and kept it only for replicas that still drew the
-- generation from it. No release does: v0.5.0, the first with scan
-- results, shipped 0018 and 0019 together and reads scan_state alone, and
-- earlier releases have no scan code, so a replica of any release keeps
-- working beside this schema during a rolling upgrade.
--
-- A build of main from between 0018 and 0019 (never released) did draw
-- from the sequence. If one moved it past scan_state after 0019 ran, the
-- results it wrote carry generations above the counter; taking the larger
-- of the two first keeps the generation above every value handed out, so
-- it still only grows. On every other database this changes nothing.
UPDATE scan_state SET generation = GREATEST(generation,
    (SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM scan_generation));

DROP SEQUENCE scan_generation;
