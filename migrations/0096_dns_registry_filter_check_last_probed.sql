-- Routine filtering checks probe only the block domain (it proves both
-- connectivity and that filtering still blocks); the allow domain is
-- probed at baseline setup, on abnormal results, on recovery, and on
-- manual checks. Record what the last round actually probed ('block' or
-- 'both') so the UI never claims a domain was checked when it was not.

ALTER TABLE dns_registry ADD COLUMN filter_check_last_probed TEXT;
