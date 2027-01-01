-- Follow-up to 20270101060000, after live testing showed client IPs can
-- rotate between requests (per-IP cooldown alone is not enough):
--  * verify_gate_code now issues a short-lived gate token; the web client
--    must present it to start a security-question challenge, so guessing
--    answers first requires knowing the (rotated, unpublished) gate code.
--  * A short global cooldown (15s -> 30s -> capped 60s) applies per account
--    on failed verification, on top of the per-IP progressive cooldown.
--    The cap is deliberately small so an attacker cannot lock the owner
--    out for long; the per-IP cooldown still escalates to 5 minutes.
--  * Legacy password login gets a per-(username, IP) progressive cooldown.

CREATE TABLE IF NOT EXISTS triple_v_internal.gate_tokens (
  token_hash text PRIMARY KEY,
  expires_at timestamptz NOT NULL DEFAULT (now() + interval '15 minutes'),
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE triple_v_internal.gate_tokens ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE triple_v_internal.gate_tokens FROM PUBLIC, anon, authenticated;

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
  v_token uuid;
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
    DELETE FROM triple_v_internal.gate_tokens WHERE expires_at <= now();
    v_token := gen_random_uuid();
    INSERT INTO triple_v_internal.gate_tokens (token_hash)
    VALUES (encode(digest(v_token::text, 'sha256'), 'hex'));
    RETURN jsonb_build_object('ok', true, 'gate_token', v_token);
  END IF;

  v_fails := coalesce(v_fails, 0) + 1;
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

CREATE OR REPLACE FUNCTION triple_v_internal.gate_token_valid(p_token text)
RETURNS boolean
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
  SELECT EXISTS (
    SELECT 1 FROM triple_v_internal.gate_tokens
     WHERE token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex')
       AND expires_at > now()
  );
$function$;
REVOKE ALL ON FUNCTION triple_v_internal.gate_token_valid(text) FROM PUBLIC, anon, authenticated;

-- Gated challenge starter for the web client. Generic refusal shape.
CREATE OR REPLACE FUNCTION public.begin_security_challenge_gated(p_username text, p_gate_token text)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  v_canonical_username text;
  v_result jsonb;
BEGIN
  IF NOT triple_v_internal.gate_token_valid(p_gate_token) THEN
    RETURN jsonb_build_object('ok', false);
  END IF;
  SELECT ar.username INTO v_canonical_username
    FROM public.account_requests ar
   WHERE lower(ar.username) = lower(trim(coalesce(p_username, '')))
     AND ar.status = 'approved'
   LIMIT 1;
  IF v_canonical_username IS NULL THEN
    RETURN jsonb_build_object('ok', false);
  END IF;
  v_result := triple_v_internal.start_security_challenge(v_canonical_username);
  IF coalesce((v_result ->> 'ok')::boolean, false) THEN
    RETURN v_result;
  END IF;
  RETURN jsonb_build_object('ok', false);
END;
$function$;
REVOKE ALL ON FUNCTION public.begin_security_challenge_gated(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.begin_security_challenge_gated(text, text) TO anon, authenticated;

-- Global soft cooldown: start_security_challenge now also honours
-- security_question_progress.banned_until (set on failure, capped 60s).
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
  v_global_locked timestamptz;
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

  INSERT INTO public.security_question_progress (username)
  VALUES (p_canonical_username)
  ON CONFLICT (username) DO NOTHING;
  SELECT banned_until INTO v_global_locked
    FROM public.security_question_progress
   WHERE username = p_canonical_username;
  IF v_global_locked IS NOT NULL AND v_global_locked > now() THEN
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

  SELECT used_question_ids INTO v_used
    FROM public.security_question_progress
   WHERE username = p_canonical_username FOR UPDATE;

  IF coalesce(cardinality(v_used), 0) >= 36 THEN
    v_used := '{}';
    UPDATE public.security_question_progress
       SET used_question_ids = '{}', updated_at = now()
     WHERE username = p_canonical_username;
  END IF;

  SELECT array_agg(id ORDER BY random()) INTO v_ids
    FROM (SELECT q.id FROM public.security_questions q
           WHERE q.active AND NOT (q.id = ANY(coalesce(v_used, '{}')))
           ORDER BY random() LIMIT 6) pick;
  IF coalesce(cardinality(v_ids), 0) < 6 THEN
    v_used := '{}';
    UPDATE public.security_question_progress
       SET used_question_ids = '{}', updated_at = now()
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
         updated_at = now()
   WHERE username = p_canonical_username;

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

-- verify: same generic shape; failure now also sets the capped global
-- cooldown based on recent failures across addresses.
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
  v_total_fails integer;
  v_cooldown integer;
  v_global_cooldown integer;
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
     WHERE username = v_account_username;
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

  SELECT coalesce(sum(fail_count), 0)::integer INTO v_total_fails
    FROM triple_v_internal.security_login_attempts
   WHERE username = v_username AND updated_at > now() - interval '1 hour';
  v_global_cooldown := least(60, 15 * power(2, least(greatest(v_total_fails, 1) - 1, 2)))::integer;
  INSERT INTO public.security_question_progress (username, banned_until, updated_at)
  VALUES (v_username, now() + make_interval(secs => v_global_cooldown), now())
  ON CONFLICT (username) DO UPDATE
     SET banned_until = excluded.banned_until, updated_at = now();

  RETURN jsonb_build_object('passed', false);
END;
$function$;

-- Legacy password login cooldown per (username, IP).
CREATE TABLE IF NOT EXISTS triple_v_internal.password_login_attempts (
  username text NOT NULL,
  ip_hash text NOT NULL,
  fail_count integer NOT NULL DEFAULT 0,
  locked_until timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (username, ip_hash)
);
ALTER TABLE triple_v_internal.password_login_attempts ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE triple_v_internal.password_login_attempts FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.login_account(p_username text, p_password text)
RETURNS TABLE(id bigint, username text, status text, usage_seconds bigint)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'public', 'extensions', 'triple_v_internal', 'pg_temp'
AS $function$
DECLARE
  v_ip text := triple_v_internal.request_ip_hash();
  v_key text := lower(trim(coalesce(p_username, '')));
  v_locked timestamptz;
  v_fails integer;
  r record;
BEGIN
  SELECT locked_until INTO v_locked
    FROM triple_v_internal.password_login_attempts
   WHERE username = v_key AND ip_hash = v_ip;
  IF v_locked IS NOT NULL AND v_locked > now() THEN
    RETURN;
  END IF;

  SELECT a.id, a.username, a.status, a.usage_seconds, a.password
    INTO r
    FROM public.account_requests a
   WHERE lower(a.username) = v_key
   LIMIT 1;

  IF r.id IS NOT NULL AND triple_v_internal.password_matches(r.password, p_password) THEN
    DELETE FROM triple_v_internal.password_login_attempts
     WHERE username = v_key AND ip_hash = v_ip;
    id := r.id; username := r.username; status := r.status; usage_seconds := r.usage_seconds;
    RETURN NEXT;
    RETURN;
  END IF;

  INSERT INTO triple_v_internal.password_login_attempts (username, ip_hash)
  VALUES (v_key, v_ip)
  ON CONFLICT (username, ip_hash) DO NOTHING;
  SELECT CASE WHEN updated_at < now() - interval '1 hour' THEN 0 ELSE fail_count END
    INTO v_fails
    FROM triple_v_internal.password_login_attempts
   WHERE username = v_key AND ip_hash = v_ip
   FOR UPDATE;
  v_fails := coalesce(v_fails, 0) + 1;
  UPDATE triple_v_internal.password_login_attempts
     SET fail_count = v_fails,
         locked_until = now() + make_interval(secs => least(300, 15 * power(2, least(v_fails - 1, 5)))::integer),
         updated_at = now()
   WHERE username = v_key AND ip_hash = v_ip;
  RETURN;
END;
$function$;
GRANT EXECUTE ON FUNCTION public.login_account(text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.verify_gate_code(text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.verify_security_challenge(uuid, jsonb) TO anon, authenticated;
