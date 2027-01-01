-- After the gated web client was deployed and verified live, remove the
-- ungated username-only challenge starter so security questions can only be
-- started with a valid gate token (web) or the legacy password (Android).
DROP FUNCTION IF EXISTS public.begin_security_challenge(text);
