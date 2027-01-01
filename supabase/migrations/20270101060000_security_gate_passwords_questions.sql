-- Security items 1/2/3 (2027-01-01):
--  1) Gate code verified server-side against a bcrypt hash (no code or hash
--     in the published client). The hash row is inserted out-of-band at apply
--     time so no offline target is published in this repository.
--  2) account_requests.password: existing unsalted SHA-256 values are wrapped
--     in salted bcrypt; every verify/set path goes through the helpers below
--     and the hash is never returned to clients (column-level grants).
--  3) Security-question login: generic responses only (no correct-answer
--     count, no account status, no ban expiry), progressive per-IP cooldown.
--     Pass rule unchanged: at least 4 of 6.
-- The chat_* RPC gateway and its session-proof model are untouched.

CREATE SCHEMA IF NOT EXISTS triple_v_internal;
REVOKE ALL ON SCHEMA triple_v_internal FROM PUBLIC, anon, authenticated;

-- ── Helpers ────────────────────────────────────────────────────────────────
CREATE OR REPLACE FUNCTION triple_v_internal.request_ip_hash()
RETURNS text
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'pg_temp'
AS $function$
DECLARE
  v_headers jsonb;
  v_ip text;
BEGIN
  BEGIN
    v_headers := nullif(current_setting('request.headers', true), '')::jsonb;
  EXCEPTION WHEN others THEN
    v_headers := NULL;
  END;
  v_ip := coalesce(
    nullif(trim(v_headers ->> 'cf-connecting-ip'), ''),
    nullif(trim(v_headers ->> 'x-real-ip'), ''),
    nullif(trim(split_part(coalesce(v_headers ->> 'x-forwarded-for', ''), ',', 1)), ''),
    'unknown'
  );
  RETURN encode(digest(v_ip, 'sha256'), 'hex');
END;
$function$;

-- Normalise a password input the way legacy clients send it: they send
-- sha256(password) as 64 hex chars; a raw password is hashed to that form
-- first, so both forms verify against the same stored bcrypt value.
CREATE OR REPLACE FUNCTION triple_v_internal.password_normalised(p_input text)
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'pg_temp'
AS $function$
  SELECT CASE
    WHEN p_input ~ '^[0-9a-fA-F]{64}$' THEN lower(p_input)
    ELSE encode(digest(coalesce(p_input, ''), 'sha256'), 'hex')
  END;
$function$;

CREATE OR REPLACE FUNCTION triple_v_internal.hash_password_input(p_input text)
RETURNS text
LANGUAGE sql
VOLATILE
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'pg_temp'
AS $function$
  SELECT crypt(triple_v_internal.password_normalised(p_input), gen_salt('bf', 12));
$function$;

CREATE OR REPLACE FUNCTION triple_v_internal.password_matches(p_stored text, p_candidate text)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'pg_temp'
AS $function$
BEGIN
  IF p_stored IS NULL OR nullif(p_candidate, '') IS NULL THEN
    RETURN false;
  END IF;
  IF p_stored ~ '^\$2[aby]\$' THEN
    RETURN crypt(triple_v_internal.password_normalised(p_candidate), p_stored) = p_stored;
  END IF;
  -- Pre-migration fallback (should not exist after the wrap below).
  RETURN p_stored = triple_v_internal.password_normalised(p_candidate);
END;
$function$;

REVOKE ALL ON FUNCTION triple_v_internal.request_ip_hash() FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION triple_v_internal.password_normalised(text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION triple_v_internal.hash_password_input(text) FROM PUBLIC, anon, authenticated;
REVOKE ALL ON FUNCTION triple_v_internal.password_matches(text, text) FROM PUBLIC, anon, authenticated;

-- ── Item 1: server-side gate ───────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS triple_v_internal.gate_config (
  id boolean PRIMARY KEY DEFAULT true CHECK (id),
  code_hash text NOT NULL,
  updated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS triple_v_internal.gate_attempts (
  ip_hash text PRIMARY KEY,
  fail_count integer NOT NULL DEFAULT 0,
  locked_until timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE triple_v_internal.gate_config ENABLE ROW LEVEL SECURITY;
ALTER TABLE triple_v_internal.gate_attempts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE triple_v_internal.gate_config FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE triple_v_internal.gate_attempts FROM PUBLIC, anon, authenticated;

-- Inserted at apply time (bcrypt hash only, never the code itself):
-- INSERT INTO triple_v_internal.gate_config (id, code_hash)
-- VALUES (true, '<bcrypt-hash-of-normalised-code>')
-- ON CONFLICT (id) DO UPDATE SET code_hash = excluded.code_hash, updated_at = now();

CREATE OR REPLACE FUNCTION public.verify_gate_code(p_code text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  v_hash text;
  v_ip text := triple_v_internal.request_ip_hash();
  v_normalised text := regexp_replace(lower(coalesce(p_code, '')), '[\s\-_]+', '', 'g');
  v_fails integer;
  v_locked timestamptz;
BEGIN
  SELECT code_hash INTO v_hash FROM triple_v_internal.gate_config WHERE id = true;
  IF v_hash IS NULL OR v_normalised = '' THEN
    RETURN jsonb_build_object('ok', false);
  END IF;

  SELECT fail_count, locked_until INTO v_fails, v_locked
    FROM triple_v_internal.gate_attempts WHERE ip_hash = v_ip FOR UPDATE;
  IF v_locked IS NOT NULL AND v_locked > now() THEN
    RETURN jsonb_build_object('ok', false);
  END IF;

  IF crypt(v_normalised, v_hash) = v_hash THEN
    DELETE FROM triple_v_internal.gate_attempts WHERE ip_hash = v_ip;
    RETURN jsonb_build_object('ok', true);
  END IF;

  v_fails := coalesce(v_fails, 0) + 1;
  -- Progressive per-IP cooldown: 5 fails -> 1m, then doubling, cap 30m.
  -- A correct code from another IP is never affected.
  v_locked := CASE WHEN v_fails >= 5
    THEN now() + make_interval(secs => least(1800, 60 * power(2, least(v_fails - 5, 5)))::integer)
    ELSE NULL END;
  INSERT INTO triple_v_internal.gate_attempts (ip_hash, fail_count, locked_until, updated_at)
  VALUES (v_ip, v_fails, v_locked, now())
  ON CONFLICT (ip_hash) DO UPDATE
    SET fail_count = excluded.fail_count, locked_until = excluded.locked_until, updated_at = now();
  RETURN jsonb_build_object('ok', false);
END;
$function$;
REVOKE ALL ON FUNCTION public.verify_gate_code(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.verify_gate_code(text) TO anon, authenticated;

-- ── Item 2: wrap stored passwords in bcrypt + hash on every write ──────────
UPDATE public.account_requests
   SET password = crypt(lower(password), gen_salt('bf', 12))
 WHERE password ~ '^[0-9a-fA-F]{64}$';

UPDATE public.account_requests
   SET password = triple_v_internal.hash_password_input(password)
 WHERE password IS NOT NULL AND password !~ '^\$2[aby]\$';

CREATE OR REPLACE FUNCTION triple_v_internal.hash_account_password()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
BEGIN
  IF NEW.password IS NOT NULL AND NEW.password !~ '^\$2[aby]\$' THEN
    NEW.password := triple_v_internal.hash_password_input(NEW.password);
  END IF;
  RETURN NEW;
END;
$function$;
REVOKE ALL ON FUNCTION triple_v_internal.hash_account_password() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS account_requests_hash_password ON public.account_requests;
CREATE TRIGGER account_requests_hash_password
  BEFORE INSERT OR UPDATE OF password ON public.account_requests
  FOR EACH ROW EXECUTE FUNCTION triple_v_internal.hash_account_password();

-- The hash must never be readable through the API: drop the permissive
-- SELECT policies and switch to column-level grants that exclude password
-- (and face descriptors). Admin (by email policy) keeps the columns the
-- Secret Hub actually uses.
DROP POLICY IF EXISTS "admin_select" ON public.account_requests;
DROP POLICY IF EXISTS "Users can view own account" ON public.account_requests;
REVOKE ALL ON TABLE public.account_requests FROM anon, authenticated;
GRANT INSERT (username, password, status) ON public.account_requests TO anon;
GRANT SELECT (id, username, status, created_at, usage_seconds,
              device_fingerprint, device_last_seen_fp, device_bind_count,
              session_updated_at, client_face_url, admin_face_url)
  ON public.account_requests TO authenticated;
GRANT UPDATE (status, device_fingerprint, device_last_seen_fp, device_bind_count)
  ON public.account_requests TO authenticated;

-- Registration: store only bcrypt, answer generically whether the username
-- is new or already taken (no enumeration), keep auto-approval window.
CREATE OR REPLACE FUNCTION public.register_account(p_username text, p_password text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  v_status text := 'pending';
BEGIN
  IF p_username IS NULL
     OR p_username !~ '^[a-zA-Z0-9_]{3,20}$'
     OR p_password IS NULL
     OR length(p_password) <> 64
     OR p_password !~ '^[0-9a-fA-F]{64}$' THEN
    RAISE EXCEPTION 'Invalid registration data';
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended(lower(p_username), 0));

  IF NOT EXISTS (SELECT 1 FROM public.account_requests WHERE lower(username) = lower(p_username)) THEN
    IF EXISTS (SELECT 1 FROM public.account_auto_approval_window
                WHERE id = true AND enabled = true AND expires_at > now()) THEN
      v_status := 'approved';
    END IF;
    INSERT INTO public.account_requests (username, password, status)
    VALUES (p_username, triple_v_internal.hash_password_input(p_password), v_status);
  END IF;

  -- Constant shape: reveals neither existence nor approval state.
  RETURN jsonb_build_object('ok', true, 'status', 'pending');
END;
$function$;

-- Legacy password login (paused Android client): same result shape, but
-- verification now goes through bcrypt. Status is only returned to a caller
-- that already proved the password.
CREATE OR REPLACE FUNCTION public.login_account(p_username text, p_password text)
RETURNS TABLE(id bigint, username text, status text, usage_seconds bigint)
LANGUAGE sql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
  SELECT a.id, a.username, a.status, a.usage_seconds
    FROM public.account_requests a
   WHERE lower(a.username) = lower(coalesce(p_username, ''))
     AND triple_v_internal.password_matches(a.password, p_password)
   LIMIT 1;
$function$;

-- Session/device/usage RPCs: session proof first (no bcrypt cost on the
-- heartbeat path), legacy password only as fallback, verified via bcrypt.
CREATE OR REPLACE FUNCTION public.begin_session(p_id bigint, p_password text, p_session_id text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  r public.account_requests%rowtype;
  stale boolean;
BEGIN
  SELECT * INTO r FROM public.account_requests WHERE id = p_id AND status = 'approved' LIMIT 1;
  IF NOT FOUND OR (
       NOT triple_v_internal.refresh_passwordless_login_session(p_id, p_password)
       AND NOT triple_v_internal.password_matches(r.password, p_password)
     ) THEN
    RETURN jsonb_build_object('allowed', false, 'reason', 'invalid_auth_proof');
  END IF;
  stale := r.session_updated_at IS NULL OR r.session_updated_at < now() - interval '90 seconds';
  IF nullif(trim(coalesce(r.session_id, '')), '') IS NOT NULL
     AND r.session_id <> p_session_id AND NOT stale THEN
    RETURN jsonb_build_object('allowed', false, 'reason', 'session_in_use');
  END IF;
  UPDATE public.account_requests SET session_id = p_session_id, session_updated_at = now() WHERE id = p_id;
  RETURN jsonb_build_object('allowed', true, 'reason', 'session_started');
END;
$function$;

CREATE OR REPLACE FUNCTION public.sync_device_binding(p_id bigint, p_password text, p_fingerprint text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  r public.account_requests%rowtype;
  allowed boolean := false;
  just_bound boolean := false;
  reason text := null;
BEGIN
  SELECT * INTO r FROM public.account_requests WHERE id = p_id AND status = 'approved' LIMIT 1;
  IF NOT FOUND OR (
       NOT triple_v_internal.refresh_passwordless_login_session(p_id, p_password)
       AND NOT triple_v_internal.password_matches(r.password, p_password)
     ) THEN
    RETURN jsonb_build_object('allowed', false, 'bound', false, 'just_bound', false, 'reason', 'invalid_auth_proof');
  END IF;
  IF nullif(trim(coalesce(r.device_fingerprint, '')), '') IS NULL THEN
    UPDATE public.account_requests
       SET device_fingerprint = p_fingerprint, device_last_seen_fp = p_fingerprint,
           device_bind_count = coalesce(device_bind_count, 0) + 1
     WHERE id = p_id;
    allowed := true; just_bound := true;
  ELSIF r.device_fingerprint = p_fingerprint THEN
    UPDATE public.account_requests SET device_last_seen_fp = p_fingerprint WHERE id = p_id;
    allowed := true;
  ELSE
    reason := 'device_mismatch';
  END IF;
  RETURN jsonb_build_object('allowed', allowed, 'bound', r.device_fingerprint IS NOT NULL,
                            'just_bound', just_bound, 'reason', reason);
END;
$function$;

CREATE OR REPLACE FUNCTION public.heartbeat_usage(p_id bigint, p_password text, p_increment bigint, p_session_id text DEFAULT NULL::text)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  r public.account_requests%rowtype;
  new_usage bigint;
BEGIN
  SELECT * INTO r FROM public.account_requests WHERE id = p_id AND status = 'approved' LIMIT 1;
  IF NOT FOUND OR (
       NOT triple_v_internal.refresh_passwordless_login_session(p_id, p_password)
       AND NOT triple_v_internal.password_matches(r.password, p_password)
     ) THEN
    RETURN null;
  END IF;
  IF p_session_id IS NOT NULL
     AND nullif(trim(coalesce(r.session_id, '')), '') IS NOT NULL
     AND r.session_id <> p_session_id THEN
    RETURN null;
  END IF;
  new_usage := coalesce(r.usage_seconds, 0) + greatest(coalesce(p_increment, 0), 0);
  UPDATE public.account_requests SET usage_seconds = new_usage, session_updated_at = now() WHERE id = p_id;
  RETURN new_usage;
END;
$function$;

CREATE OR REPLACE FUNCTION public.end_session(p_id bigint, p_password text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  r public.account_requests%rowtype;
BEGIN
  SELECT * INTO r FROM public.account_requests WHERE id = p_id LIMIT 1;
  IF NOT FOUND OR (
       NOT triple_v_internal.refresh_passwordless_login_session(p_id, p_password)
       AND NOT triple_v_internal.password_matches(r.password, p_password)
     ) THEN
    RETURN jsonb_build_object('ended', false);
  END IF;
  UPDATE public.account_requests SET session_id = null, session_updated_at = null WHERE id = p_id;
  UPDATE triple_v_internal.passwordless_login_sessions
     SET revoked_at = now()
   WHERE account_id = p_id AND token::text = p_password AND revoked_at IS NULL;
  RETURN jsonb_build_object('ended', true);
END;
$function$;

-- ── Item 3: generic security-question login + progressive cooldown ─────────
CREATE TABLE IF NOT EXISTS triple_v_internal.security_login_attempts (
  username text NOT NULL,
  ip_hash text NOT NULL,
  fail_count integer NOT NULL DEFAULT 0,
  locked_until timestamptz,
  challenge_count integer NOT NULL DEFAULT 0,
  challenge_window_start timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (username, ip_hash)
);
ALTER TABLE triple_v_internal.security_login_attempts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE triple_v_internal.security_login_attempts FROM PUBLIC, anon, authenticated;

ALTER TABLE public.security_question_challenges ADD COLUMN IF NOT EXISTS ip_hash text;

-- Question bank / progress / challenges are only touched by SECURITY DEFINER
-- functions; no direct API access for anon or authenticated clients.
REVOKE ALL ON TABLE public.security_questions FROM anon, authenticated;
REVOKE ALL ON TABLE public.security_question_progress FROM anon, authenticated;
REVOKE ALL ON TABLE public.security_question_challenges FROM anon, authenticated;

-- Shared challenge starter. Returns {ok:true, token, questions} or {ok:false}
-- for every other situation (unknown user, not approved, cooling down,
-- question bank unavailable, challenge rate limit) with no distinguishing
-- detail. Cooldown is per (username, IP): an attacker can only slow down
-- their own address, never lock the account owner out from elsewhere.
CREATE OR REPLACE FUNCTION triple_v_internal.start_security_challenge(p_canonical_username text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  v_enabled boolean;
  v_count integer;
  v_used integer[];
  v_ids integer[];
  v_token uuid;
  v_questions jsonb;
  v_active_count integer;
  v_ip text := triple_v_internal.request_ip_hash();
  v_locked timestamptz;
  v_challenge_count integer;
  v_window timestamptz;
BEGIN
  SELECT questions_enabled, question_count INTO v_enabled, v_count
    FROM public.app_security_settings WHERE id = true;
  SELECT count(*)::integer INTO v_active_count FROM public.security_questions WHERE active;
  IF coalesce(v_enabled, false) IS NOT TRUE
     OR coalesce(v_count, 0) <> 36
     OR coalesce(v_active_count, 0) < 6 THEN
    RETURN jsonb_build_object('ok', false);
  END IF;

  INSERT INTO triple_v_internal.security_login_attempts (username, ip_hash)
  VALUES (p_canonical_username, v_ip)
  ON CONFLICT (username, ip_hash) DO NOTHING;

  SELECT locked_until, challenge_count, challenge_window_start
    INTO v_locked, v_challenge_count, v_window
    FROM triple_v_internal.security_login_attempts
   WHERE username = p_canonical_username AND ip_hash = v_ip
   FOR UPDATE;

  IF v_locked IS NOT NULL AND v_locked > now() THEN
    RETURN jsonb_build_object('ok', false);
  END IF;

  -- At most 10 fresh challenges per 10 minutes per (username, IP).
  IF v_window < now() - interval '10 minutes' THEN
    v_challenge_count := 0;
    v_window := now();
  END IF;
  IF coalesce(v_challenge_count, 0) >= 10 THEN
    RETURN jsonb_build_object('ok', false);
  END IF;
  UPDATE triple_v_internal.security_login_attempts
     SET challenge_count = coalesce(v_challenge_count, 0) + 1,
         challenge_window_start = v_window, updated_at = now()
   WHERE username = p_canonical_username AND ip_hash = v_ip;

  INSERT INTO public.security_question_progress (username)
  VALUES (p_canonical_username)
  ON CONFLICT (username) DO NOTHING;
  SELECT used_question_ids INTO v_used
    FROM public.security_question_progress
   WHERE username = p_canonical_username FOR UPDATE;

  IF coalesce(cardinality(v_used), 0) >= 36 THEN
    v_used := '{}';
    UPDATE public.security_question_progress
       SET used_question_ids = '{}', banned_until = null, updated_at = now()
     WHERE username = p_canonical_username;
  END IF;

  SELECT array_agg(id ORDER BY random()) INTO v_ids
    FROM (SELECT q.id FROM public.security_questions q
           WHERE q.active AND NOT (q.id = ANY(coalesce(v_used, '{}')))
           ORDER BY random() LIMIT 6) pick;
  IF coalesce(cardinality(v_ids), 0) < 6 THEN
    v_used := '{}';
    UPDATE public.security_question_progress
       SET used_question_ids = '{}', banned_until = null, updated_at = now()
     WHERE username = p_canonical_username;
    SELECT array_agg(id ORDER BY random()) INTO v_ids
      FROM (SELECT q.id FROM public.security_questions q
             WHERE q.active ORDER BY random() LIMIT 6) pick;
  END IF;
  IF coalesce(cardinality(v_ids), 0) <> 6 THEN
    RETURN jsonb_build_object('ok', false);
  END IF;

  UPDATE public.security_question_progress
     SET used_question_ids = (SELECT array_agg(DISTINCT x)
                                FROM unnest(coalesce(v_used, '{}') || v_ids) x),
         banned_until = null, updated_at = now()
   WHERE username = p_canonical_username;

  -- Only one live challenge per (username, IP).
  UPDATE public.security_question_challenges
     SET consumed = true
   WHERE username = p_canonical_username AND ip_hash = v_ip AND consumed = false;

  INSERT INTO public.security_question_challenges (username, question_ids, ip_hash)
  VALUES (p_canonical_username, v_ids, v_ip)
  RETURNING token INTO v_token;

  SELECT jsonb_agg(jsonb_build_object('id', q.id, 'prompt', q.prompt, 'options', q.options)
                   ORDER BY array_position(v_ids, q.id))
    INTO v_questions
    FROM public.security_questions q WHERE q.id = ANY(v_ids);

  RETURN jsonb_build_object('ok', true, 'token', v_token, 'questions', v_questions);
END;
$function$;
REVOKE ALL ON FUNCTION triple_v_internal.start_security_challenge(text) FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.begin_security_challenge(p_username text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  v_canonical_username text;
  v_result jsonb;
BEGIN
  SELECT ar.username INTO v_canonical_username
    FROM public.account_requests ar
   WHERE lower(ar.username) = lower(trim(coalesce(p_username, '')))
     AND ar.status = 'approved'
   LIMIT 1;
  IF v_canonical_username IS NULL THEN
    -- Constant legacy-compatible shape; reveals nothing about the account.
    RETURN jsonb_build_object('ok', false, 'found', true, 'status', 'approved',
                              'error', 'security_questions_unavailable');
  END IF;
  v_result := triple_v_internal.start_security_challenge(v_canonical_username);
  IF coalesce((v_result ->> 'ok')::boolean, false) THEN
    RETURN v_result || jsonb_build_object('found', true, 'status', 'approved', 'required', true);
  END IF;
  RETURN jsonb_build_object('ok', false, 'found', true, 'status', 'approved',
                            'error', 'security_questions_unavailable');
END;
$function$;

-- Legacy password-authenticated variant (paused Android client).
CREATE OR REPLACE FUNCTION public.begin_security_challenge(p_username text, p_password_hash text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  v_canonical_username text;
  v_stored text;
  v_result jsonb;
BEGIN
  SELECT ar.username, ar.password INTO v_canonical_username, v_stored
    FROM public.account_requests ar
   WHERE lower(ar.username) = lower(trim(coalesce(p_username, '')))
     AND ar.status = 'approved'
   LIMIT 1;
  IF v_canonical_username IS NULL
     OR NOT triple_v_internal.password_matches(v_stored, p_password_hash) THEN
    RETURN jsonb_build_object('enabled', false);
  END IF;
  v_result := triple_v_internal.start_security_challenge(v_canonical_username);
  IF coalesce((v_result ->> 'ok')::boolean, false) THEN
    RETURN jsonb_build_object('enabled', true, 'token', v_result -> 'token',
                              'questions', v_result -> 'questions');
  END IF;
  RETURN jsonb_build_object('enabled', false);
END;
$function$;

CREATE OR REPLACE FUNCTION public.verify_security_challenge(p_token uuid, p_answers jsonb)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  v_username text;
  v_ids integer[];
  v_ip text;
  v_correct integer;
  v_answer_count integer;
  v_distinct_count integer;
  v_account_id bigint;
  v_account_username text;
  v_account_status text;
  v_usage_seconds bigint;
  v_session_token uuid;
  v_fails integer;
  v_cooldown integer;
BEGIN
  SELECT username, question_ids, ip_hash
    INTO v_username, v_ids, v_ip
    FROM public.security_question_challenges
   WHERE token = p_token AND consumed = false AND expires_at > now()
   FOR UPDATE;

  IF v_username IS NULL THEN
    RETURN jsonb_build_object('passed', false);
  END IF;
  v_ip := coalesce(v_ip, triple_v_internal.request_ip_hash());

  UPDATE public.security_question_challenges SET consumed = true WHERE token = p_token;

  IF p_answers IS NULL
     OR jsonb_typeof(p_answers) IS DISTINCT FROM 'array'
     OR jsonb_array_length(p_answers) <> 6 THEN
    RETURN jsonb_build_object('passed', false);
  END IF;

  WITH parsed AS (
    SELECT
      CASE WHEN (a->>'id') ~ '^[0-9]+$' THEN (a->>'id')::integer ELSE null END AS qid,
      CASE WHEN (a->>'selected_index') ~ '^[0-9]+$' THEN (a->>'selected_index')::integer ELSE null END AS selected_index
    FROM jsonb_array_elements(p_answers) a
  )
  SELECT count(*), count(DISTINCT qid)
    INTO v_answer_count, v_distinct_count
    FROM parsed
   WHERE qid = ANY(v_ids) AND selected_index IS NOT NULL;

  IF v_answer_count <> 6 OR v_distinct_count <> 6 THEN
    RETURN jsonb_build_object('passed', false);
  END IF;

  WITH parsed AS (
    SELECT
      CASE WHEN (a->>'id') ~ '^[0-9]+$' THEN (a->>'id')::integer ELSE null END AS qid,
      CASE WHEN (a->>'selected_index') ~ '^[0-9]+$' THEN (a->>'selected_index')::integer ELSE null END AS selected_index
    FROM jsonb_array_elements(p_answers) a
  )
  SELECT count(*) INTO v_correct
    FROM parsed a
    JOIN public.security_questions q ON q.id = a.qid AND q.active
   WHERE q.correct_index = a.selected_index;

  -- Pass rule unchanged: at least 4 of 6. The count itself is never returned.
  IF v_correct >= 4 THEN
    SELECT id, username, status, usage_seconds
      INTO v_account_id, v_account_username, v_account_status, v_usage_seconds
      FROM public.account_requests
     WHERE lower(username) = lower(v_username)
     LIMIT 1;
    IF v_account_id IS NULL OR v_account_status IS DISTINCT FROM 'approved' THEN
      RETURN jsonb_build_object('passed', false);
    END IF;

    INSERT INTO triple_v_internal.passwordless_login_sessions (account_id, username)
    VALUES (v_account_id, v_account_username)
    RETURNING token INTO v_session_token;

    DELETE FROM triple_v_internal.security_login_attempts
     WHERE username = v_account_username AND ip_hash = v_ip;
    UPDATE public.security_question_progress
       SET banned_until = null, updated_at = now()
     WHERE username = v_account_username;

    RETURN jsonb_build_object(
      'passed', true,
      'token', v_session_token,
      'account', jsonb_build_object(
        'id', v_account_id,
        'username', v_account_username,
        'status', v_account_status,
        'usage_seconds', coalesce(v_usage_seconds, 0)
      )
    );
  END IF;

  -- Progressive cooldown for this (username, IP) only:
  -- 15s, 30s, 1m, 2m, 4m, then capped at 5m. Failures are forgotten after
  -- an hour without a failure, so the owner is never locked out for long
  -- and never at all from a different address.
  INSERT INTO triple_v_internal.security_login_attempts (username, ip_hash)
  VALUES (v_username, v_ip)
  ON CONFLICT (username, ip_hash) DO NOTHING;
  SELECT CASE WHEN updated_at < now() - interval '1 hour' THEN 0 ELSE fail_count END
    INTO v_fails
    FROM triple_v_internal.security_login_attempts
   WHERE username = v_username AND ip_hash = v_ip
   FOR UPDATE;
  v_fails := coalesce(v_fails, 0) + 1;
  v_cooldown := least(300, 15 * power(2, least(v_fails - 1, 5)))::integer;
  UPDATE triple_v_internal.security_login_attempts
     SET fail_count = v_fails,
         locked_until = now() + make_interval(secs => v_cooldown),
         updated_at = now()
   WHERE username = v_username AND ip_hash = v_ip;

  RETURN jsonb_build_object('passed', false);
END;
$function$;

GRANT EXECUTE ON FUNCTION public.begin_security_challenge(text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.begin_security_challenge(text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.verify_security_challenge(uuid, jsonb) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.register_account(text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.login_account(text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.begin_session(bigint, text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.sync_device_binding(bigint, text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.heartbeat_usage(bigint, text, bigint, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.end_session(bigint, text) TO anon, authenticated;
