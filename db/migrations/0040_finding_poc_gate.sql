-- S2 mechanical PoC gate. A finding's proof-of-concept script is written by an
-- agent but executed twice by the server itself: with no arguments it must
-- perform the attack and print a line starting with POC-CONFIRMED (exit 0), and
-- with the argument "control" it must send the nearest legitimate request and
-- fail (non-zero exit, no marker). Only a script passing both runs marks the
-- finding verified. Results are kept with the finding for audit.
ALTER TABLE findings ADD COLUMN IF NOT EXISTS poc_status TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS poc_script TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS poc_output TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS poc_control_output TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS poc_note TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN IF NOT EXISTS poc_attempts INTEGER NOT NULL DEFAULT 0;
