-- Triple-V security fix: close direct anon/authenticated access to
-- private_messages, message_reactions and chat_pins.
--
-- Design: SECURITY DEFINER RPC gateway. Every chat_* function derives the
-- actor from the existing short-lived passwordless session proof
-- (triple_v_internal.passwordless_login_sessions, issued after the
-- security-question challenge and held only in client memory as
-- currentAuthProof). The client never supplies its own username as identity.
-- No new secret is introduced.
--
-- Deploy order matters (see SECURITY_FIX_RUNBOOK.md): apply sections 0-6
-- FIRST (functions only, tables still open), then ship the updated
-- chat-app.html, verify with real accounts, and only then apply section 7
-- (the closure) as a deliberate, announced cutover. Do NOT run this whole
-- file in one go while old clients are live.

BEGIN;

-- ---------------------------------------------------------------------------
-- 0. Idempotency key for sends (prevents duplicate rows on double-tap /
--    retry-after-lost-response). Nullable so existing rows and the
--    auto-reply trigger keep working.
-- ---------------------------------------------------------------------------
ALTER TABLE public.private_messages
  ADD COLUMN IF NOT EXISTS client_msg_id uuid;

CREATE UNIQUE INDEX IF NOT EXISTS private_messages_sender_client_msg_id_key
  ON public.private_messages (lower(sender), client_msg_id)
  WHERE client_msg_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- 1. Actor resolution: validate + sliding-refresh the session proof.
--    Returns the canonical username; raises on any failure.
--    NOTE: the plaintext-password fallback used by begin_session et al. is
--    deliberately NOT accepted here.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION triple_v_internal.require_chat_actor(
  p_account_id bigint,
  p_proof text
)
RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_username text;
BEGIN
  IF p_account_id IS NULL
     OR nullif(btrim(coalesce(p_proof, '')), '') IS NULL THEN
    RAISE EXCEPTION 'invalid_auth_proof' USING ERRCODE = '28000';
  END IF;

  UPDATE triple_v_internal.passwordless_login_sessions s
     SET expires_at = clock_timestamp() + interval '30 minutes'
    FROM public.account_requests a
   WHERE s.token::text = p_proof
     AND s.account_id = p_account_id
     AND s.revoked_at IS NULL
     AND s.expires_at > clock_timestamp()
     AND a.id = s.account_id
     AND a.status = 'approved'
  RETURNING a.username INTO v_username;

  IF v_username IS NULL THEN
    RAISE EXCEPTION 'invalid_auth_proof' USING ERRCODE = '28000';
  END IF;

  RETURN v_username;
END;
$function$;

REVOKE ALL ON FUNCTION triple_v_internal.require_chat_actor(bigint, text)
  FROM PUBLIC, anon, authenticated;

-- Pair predicate helper (case-insensitive, matches existing client data
-- where e.g. the auto-reply trigger writes sender 'Mazen').
CREATE OR REPLACE FUNCTION triple_v_internal.chat_pair_match(
  p_sender text, p_receiver text, p_actor text, p_friend text
)
RETURNS boolean
LANGUAGE sql
IMMUTABLE
SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
  SELECT (lower(p_sender) = lower(p_actor) AND lower(p_receiver) = lower(p_friend))
      OR (lower(p_sender) = lower(p_friend) AND lower(p_receiver) = lower(p_actor));
$function$;

REVOKE ALL ON FUNCTION triple_v_internal.chat_pair_match(text, text, text, text)
  FROM PUBLIC, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 2. Message read RPCs
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.chat_msg_partners(p_account_id bigint, p_proof text)
RETURNS TABLE(friend text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  SELECT DISTINCT CASE WHEN lower(m.sender) = lower(v_actor) THEN m.receiver ELSE m.sender END
    FROM public.private_messages m
   WHERE lower(m.sender) = lower(v_actor) OR lower(m.receiver) = lower(v_actor);
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_msg_latest_id(p_account_id bigint, p_proof text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
  v_id bigint;
BEGIN
  SELECT coalesce(max(m.id), 0) INTO v_id
    FROM public.private_messages m
   WHERE lower(m.sender) = lower(v_actor) OR lower(m.receiver) = lower(v_actor);
  RETURN v_id;
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_msg_last(
  p_account_id bigint, p_proof text, p_friend text)
RETURNS TABLE(content text, created_at timestamptz, sender text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  SELECT m.content, m.created_at, m.sender
    FROM public.private_messages m
   WHERE triple_v_internal.chat_pair_match(m.sender, m.receiver, v_actor, p_friend)
   ORDER BY m.id DESC
   LIMIT 1;
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_msg_unread_count(
  p_account_id bigint, p_proof text, p_friend text, p_since timestamptz)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
  v_count bigint;
BEGIN
  IF p_since IS NULL THEN RETURN 0; END IF;
  SELECT count(*) INTO v_count
    FROM public.private_messages m
   WHERE lower(m.sender) = lower(p_friend)
     AND lower(m.receiver) = lower(v_actor)
     AND m.created_at > p_since;
  RETURN v_count;
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_msg_history(
  p_account_id bigint, p_proof text, p_friend text, p_limit integer DEFAULT 40)
RETURNS SETOF public.private_messages
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  SELECT m.*
    FROM public.private_messages m
   WHERE triple_v_internal.chat_pair_match(m.sender, m.receiver, v_actor, p_friend)
   ORDER BY m.id DESC
   LIMIT least(greatest(coalesce(p_limit, 40), 1), 100);
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_msg_poll(
  p_account_id bigint, p_proof text, p_friend text,
  p_after_id bigint, p_limit integer DEFAULT 100)
RETURNS SETOF public.private_messages
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  SELECT m.*
    FROM public.private_messages m
   WHERE m.id > coalesce(p_after_id, 0)
     AND triple_v_internal.chat_pair_match(m.sender, m.receiver, v_actor, p_friend)
   ORDER BY m.id ASC
   LIMIT least(greatest(coalesce(p_limit, 100), 1), 200);
END;
$function$;

-- Older-page cursor is the message id (stable), not created_at: rows that
-- share a timestamp were re-fetched and re-rendered by the old client.
CREATE OR REPLACE FUNCTION public.chat_msg_older(
  p_account_id bigint, p_proof text, p_friend text,
  p_before_id bigint, p_cutoff timestamptz DEFAULT NULL,
  p_limit integer DEFAULT 40)
RETURNS SETOF public.private_messages
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  SELECT m.*
    FROM public.private_messages m
   WHERE m.id < p_before_id
     AND (p_cutoff IS NULL OR m.created_at > p_cutoff)
     AND triple_v_internal.chat_pair_match(m.sender, m.receiver, v_actor, p_friend)
   ORDER BY m.id DESC
   LIMIT least(greatest(coalesce(p_limit, 40), 1), 100);
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_msg_get(
  p_account_id bigint, p_proof text, p_message_id bigint)
RETURNS SETOF public.private_messages
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  SELECT m.*
    FROM public.private_messages m
   WHERE m.id = p_message_id
     AND (lower(m.sender) = lower(v_actor) OR lower(m.receiver) = lower(v_actor));
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_msg_search(
  p_account_id bigint, p_proof text, p_query text, p_limit integer DEFAULT 100)
RETURNS TABLE(id bigint, sender text, receiver text, content text, created_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
  v_pattern text;
BEGIN
  IF length(btrim(coalesce(p_query, ''))) < 2 THEN RETURN; END IF;
  v_pattern := '%' || replace(replace(replace(p_query, '\', '\\'), '%', '\%'), '_', '\_') || '%';
  RETURN QUERY
  SELECT m.id, m.sender, m.receiver, m.content, m.created_at
    FROM public.private_messages m
   WHERE (lower(m.sender) = lower(v_actor) OR lower(m.receiver) = lower(v_actor))
     AND m.content ILIKE v_pattern ESCAPE '\'
   ORDER BY m.id DESC
   LIMIT least(greatest(coalesce(p_limit, 100), 1), 100);
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_msg_stats_rows(
  p_account_id bigint, p_proof text, p_limit integer DEFAULT 1000)
RETURNS TABLE(sender text, receiver text, created_at timestamptz, content text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  SELECT m.sender, m.receiver, m.created_at, m.content
    FROM public.private_messages m
   WHERE lower(m.sender) = lower(v_actor) OR lower(m.receiver) = lower(v_actor)
   ORDER BY m.id DESC
   LIMIT least(greatest(coalesce(p_limit, 1000), 1), 1000);
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_msg_conversation_stats(
  p_account_id bigint, p_proof text, p_friend text)
RETURNS TABLE(total bigint, sent bigint, first_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  SELECT count(*),
         count(*) FILTER (WHERE lower(m.sender) = lower(v_actor)),
         min(m.created_at)
    FROM public.private_messages m
   WHERE triple_v_internal.chat_pair_match(m.sender, m.receiver, v_actor, p_friend);
END;
$function$;

-- ---------------------------------------------------------------------------
-- 3. Message write RPCs (sender is always the actor; idempotent send)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.chat_msg_send(
  p_account_id bigint, p_proof text, p_receiver text, p_content text,
  p_client_msg_id uuid DEFAULT NULL)
RETURNS SETOF public.private_messages
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
  v_receiver text;
  v_row public.private_messages%ROWTYPE;
BEGIN
  IF p_content IS NULL OR length(p_content) = 0 OR length(p_content) > 100000 THEN
    RAISE EXCEPTION 'invalid_content' USING ERRCODE = '22023';
  END IF;

  SELECT a.username INTO v_receiver
    FROM public.account_requests a
   WHERE lower(a.username) = lower(btrim(coalesce(p_receiver, '')))
     AND a.status = 'approved'
   LIMIT 1;
  IF v_receiver IS NULL THEN
    RAISE EXCEPTION 'receiver_not_found' USING ERRCODE = '22023';
  END IF;

  INSERT INTO public.private_messages (sender, receiver, content, client_msg_id)
  VALUES (v_actor, v_receiver, p_content, p_client_msg_id)
  ON CONFLICT (lower(sender), client_msg_id) WHERE client_msg_id IS NOT NULL
  DO NOTHING
  RETURNING * INTO v_row;

  IF v_row.id IS NULL THEN
    -- Duplicate submission (double-tap / retry): return the original row.
    SELECT m.* INTO v_row
      FROM public.private_messages m
     WHERE lower(m.sender) = lower(v_actor)
       AND m.client_msg_id = p_client_msg_id;
  END IF;

  RETURN NEXT v_row;
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_msg_edit(
  p_account_id bigint, p_proof text, p_message_id bigint, p_content text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  IF p_content IS NULL OR length(p_content) = 0 OR length(p_content) > 100000 THEN
    RAISE EXCEPTION 'invalid_content' USING ERRCODE = '22023';
  END IF;
  UPDATE public.private_messages m
     SET content = p_content
   WHERE m.id = p_message_id
     AND lower(m.sender) = lower(v_actor)
     AND m.created_at > clock_timestamp() - interval '1 hour';
  RETURN FOUND;
END;
$function$;

-- Delete keeps the existing tombstone behaviour; no hard delete path.
CREATE OR REPLACE FUNCTION public.chat_msg_delete(
  p_account_id bigint, p_proof text, p_message_id bigint)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  UPDATE public.private_messages m
     SET content = '{"type":"deleted"}'
   WHERE m.id = p_message_id
     AND lower(m.sender) = lower(v_actor);
  RETURN FOUND;
END;
$function$;

-- ---------------------------------------------------------------------------
-- 4. Reactions and poll votes (party-checked; username is the actor)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.chat_reaction_toggle(
  p_account_id bigint, p_proof text, p_message_id bigint, p_emoji text)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
  v_existing public.message_reactions%ROWTYPE;
BEGIN
  IF p_emoji IS NULL OR length(p_emoji) = 0 OR length(p_emoji) > 32
     OR p_emoji LIKE 'poll:%' THEN
    RAISE EXCEPTION 'invalid_emoji' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.private_messages m
     WHERE m.id = p_message_id
       AND (lower(m.sender) = lower(v_actor) OR lower(m.receiver) = lower(v_actor))
  ) THEN
    RAISE EXCEPTION 'message_not_found' USING ERRCODE = '22023';
  END IF;

  SELECT r.* INTO v_existing
    FROM public.message_reactions r
   WHERE r.message_id = p_message_id
     AND lower(r.username) = lower(v_actor)
     AND r.emoji NOT LIKE 'poll:%'
   LIMIT 1;

  IF v_existing.id IS NOT NULL AND v_existing.emoji = p_emoji THEN
    DELETE FROM public.message_reactions WHERE id = v_existing.id;
  ELSIF v_existing.id IS NOT NULL THEN
    UPDATE public.message_reactions SET emoji = p_emoji WHERE id = v_existing.id;
  ELSE
    INSERT INTO public.message_reactions (message_id, username, emoji)
    VALUES (p_message_id, v_actor, p_emoji);
  END IF;
  RETURN true;
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_reactions_list(
  p_account_id bigint, p_proof text, p_message_ids bigint[])
RETURNS TABLE(message_id bigint, emoji text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  SELECT r.message_id, r.emoji
    FROM public.message_reactions r
    JOIN public.private_messages m ON m.id = r.message_id
   WHERE r.message_id = ANY(coalesce(p_message_ids, '{}'::bigint[]))
     AND r.emoji NOT LIKE 'poll:%'
     AND (lower(m.sender) = lower(v_actor) OR lower(m.receiver) = lower(v_actor));
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_poll_vote(
  p_account_id bigint, p_proof text, p_message_id bigint, p_option_index integer)
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
  v_content text;
  v_payload jsonb;
  v_multiple boolean;
  v_option_count integer;
  v_emoji text := 'poll:' || p_option_index::text;
  v_same_id integer;
  v_first_id integer;
BEGIN
  SELECT m.content INTO v_content
    FROM public.private_messages m
   WHERE m.id = p_message_id
     AND (lower(m.sender) = lower(v_actor) OR lower(m.receiver) = lower(v_actor));
  IF v_content IS NULL THEN
    RAISE EXCEPTION 'message_not_found' USING ERRCODE = '22023';
  END IF;

  BEGIN
    v_payload := v_content::jsonb;
  EXCEPTION WHEN others THEN
    RAISE EXCEPTION 'not_a_poll' USING ERRCODE = '22023';
  END;
  IF v_payload->>'type' IS DISTINCT FROM 'poll'
     OR jsonb_typeof(v_payload->'options') IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'not_a_poll' USING ERRCODE = '22023';
  END IF;
  v_multiple := coalesce((v_payload->>'multiple')::boolean, false);
  v_option_count := jsonb_array_length(v_payload->'options');
  IF p_option_index IS NULL OR p_option_index < 0 OR p_option_index >= v_option_count THEN
    RAISE EXCEPTION 'invalid_option' USING ERRCODE = '22023';
  END IF;

  SELECT r.id INTO v_same_id
    FROM public.message_reactions r
   WHERE r.message_id = p_message_id
     AND lower(r.username) = lower(v_actor)
     AND r.emoji = v_emoji
   LIMIT 1;
  SELECT r.id INTO v_first_id
    FROM public.message_reactions r
   WHERE r.message_id = p_message_id
     AND lower(r.username) = lower(v_actor)
     AND r.emoji LIKE 'poll:%'
   ORDER BY r.id
   LIMIT 1;

  IF v_same_id IS NOT NULL THEN
    DELETE FROM public.message_reactions WHERE id = v_same_id;
  ELSIF NOT v_multiple AND v_first_id IS NOT NULL THEN
    UPDATE public.message_reactions SET emoji = v_emoji WHERE id = v_first_id;
  ELSE
    INSERT INTO public.message_reactions (message_id, username, emoji)
    VALUES (p_message_id, v_actor, v_emoji);
  END IF;
  RETURN true;
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_poll_votes(
  p_account_id bigint, p_proof text, p_message_id bigint)
RETURNS TABLE(username text, emoji text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  SELECT r.username, r.emoji
    FROM public.message_reactions r
    JOIN public.private_messages m ON m.id = r.message_id
   WHERE r.message_id = p_message_id
     AND r.emoji LIKE 'poll:%'
     AND (lower(m.sender) = lower(v_actor) OR lower(m.receiver) = lower(v_actor));
END;
$function$;

-- ---------------------------------------------------------------------------
-- 5. Pins (returns replaced rows so the client can keep pin history)
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.chat_pin_get(
  p_account_id bigint, p_proof text, p_friend text)
RETURNS TABLE(message_id text, snippet text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  SELECT p.message_id, p.snippet
    FROM public.chat_pins p
   WHERE triple_v_internal.chat_pair_match(p.user_a, p.user_b, v_actor, p_friend)
   ORDER BY p.id DESC
   LIMIT 1;
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_pin_set(
  p_account_id bigint, p_proof text, p_friend text,
  p_message_id bigint, p_snippet text)
RETURNS TABLE(user_a text, user_b text, message_id text, snippet text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
  v_friend text;
BEGIN
  SELECT a.username INTO v_friend
    FROM public.account_requests a
   WHERE lower(a.username) = lower(btrim(coalesce(p_friend, '')))
     AND a.status = 'approved'
   LIMIT 1;
  IF v_friend IS NULL THEN
    RAISE EXCEPTION 'friend_not_found' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (
    SELECT 1 FROM public.private_messages m
     WHERE m.id = p_message_id
       AND triple_v_internal.chat_pair_match(m.sender, m.receiver, v_actor, v_friend)
  ) THEN
    RAISE EXCEPTION 'message_not_found' USING ERRCODE = '22023';
  END IF;

  RETURN QUERY
  DELETE FROM public.chat_pins p
   WHERE triple_v_internal.chat_pair_match(p.user_a, p.user_b, v_actor, v_friend)
  RETURNING p.user_a, p.user_b, p.message_id, p.snippet;

  INSERT INTO public.chat_pins (user_a, user_b, message_id, snippet)
  VALUES (v_actor, v_friend, p_message_id::text, left(coalesce(p_snippet, ''), 200));
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_pin_clear(
  p_account_id bigint, p_proof text, p_friend text)
RETURNS TABLE(user_a text, user_b text, message_id text, snippet text)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
BEGIN
  RETURN QUERY
  DELETE FROM public.chat_pins p
   WHERE triple_v_internal.chat_pair_match(p.user_a, p.user_b, v_actor, p_friend)
  RETURNING p.user_a, p.user_b, p.message_id, p.snippet;
END;
$function$;

-- ---------------------------------------------------------------------------
-- 6. Execute grants: anon is only the transport role; identity is the proof.
-- ---------------------------------------------------------------------------
REVOKE ALL ON FUNCTION
  public.chat_msg_partners(bigint, text),
  public.chat_msg_latest_id(bigint, text),
  public.chat_msg_last(bigint, text, text),
  public.chat_msg_unread_count(bigint, text, text, timestamptz),
  public.chat_msg_history(bigint, text, text, integer),
  public.chat_msg_poll(bigint, text, text, bigint, integer),
  public.chat_msg_older(bigint, text, text, bigint, timestamptz, integer),
  public.chat_msg_get(bigint, text, bigint),
  public.chat_msg_search(bigint, text, text, integer),
  public.chat_msg_stats_rows(bigint, text, integer),
  public.chat_msg_conversation_stats(bigint, text, text),
  public.chat_msg_send(bigint, text, text, text, uuid),
  public.chat_msg_edit(bigint, text, bigint, text),
  public.chat_msg_delete(bigint, text, bigint),
  public.chat_reaction_toggle(bigint, text, bigint, text),
  public.chat_reactions_list(bigint, text, bigint[]),
  public.chat_poll_vote(bigint, text, bigint, integer),
  public.chat_poll_votes(bigint, text, bigint),
  public.chat_pin_get(bigint, text, text),
  public.chat_pin_set(bigint, text, text, bigint, text),
  public.chat_pin_clear(bigint, text, text)
FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
  public.chat_msg_partners(bigint, text),
  public.chat_msg_latest_id(bigint, text),
  public.chat_msg_last(bigint, text, text),
  public.chat_msg_unread_count(bigint, text, text, timestamptz),
  public.chat_msg_history(bigint, text, text, integer),
  public.chat_msg_poll(bigint, text, text, bigint, integer),
  public.chat_msg_older(bigint, text, text, bigint, timestamptz, integer),
  public.chat_msg_get(bigint, text, bigint),
  public.chat_msg_search(bigint, text, text, integer),
  public.chat_msg_stats_rows(bigint, text, integer),
  public.chat_msg_conversation_stats(bigint, text, text),
  public.chat_msg_send(bigint, text, text, text, uuid),
  public.chat_msg_edit(bigint, text, bigint, text),
  public.chat_msg_delete(bigint, text, bigint),
  public.chat_reaction_toggle(bigint, text, bigint, text),
  public.chat_reactions_list(bigint, text, bigint[]),
  public.chat_poll_vote(bigint, text, bigint, integer),
  public.chat_poll_votes(bigint, text, bigint),
  public.chat_pin_get(bigint, text, text),
  public.chat_pin_set(bigint, text, text, bigint, text),
  public.chat_pin_clear(bigint, text, text)
TO anon, authenticated;

-- ---------------------------------------------------------------------------
-- 7. Close the tables: drop EVERY policy (including production drift not in
--    migrations), revoke table/sequence grants, leave Realtime publication.
--    service_role keeps access for admin tooling. RLS stays enabled, so
--    with no policies and no grants, anon/authenticated get nothing.
-- ---------------------------------------------------------------------------
DO $do$
DECLARE r record;
BEGIN
  FOR r IN
    SELECT schemaname, tablename, policyname
      FROM pg_policies
     WHERE schemaname = 'public'
       AND tablename IN ('private_messages', 'message_reactions', 'chat_pins')
  LOOP
    EXECUTE format('DROP POLICY %I ON %I.%I', r.policyname, r.schemaname, r.tablename);
  END LOOP;
END;
$do$;

REVOKE ALL ON TABLE public.private_messages FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.message_reactions FROM PUBLIC, anon, authenticated;
REVOKE ALL ON TABLE public.chat_pins FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.private_messages_id_seq FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.message_reactions_id_seq FROM PUBLIC, anon, authenticated;
REVOKE ALL ON SEQUENCE public.chat_pins_id_seq FROM PUBLIC, anon, authenticated;

-- postgres_changes would leak rows to any subscriber with table access;
-- the client now relies on its existing 1s conversation polling and 8s
-- home polling (see runbook for the latency trade-off). chat_pins was
-- never in the publication. The legacy public.messages table is untouched
-- by this migration and remains a separate cleanup item.
DO $do$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_publication_tables
              WHERE pubname = 'supabase_realtime' AND schemaname = 'public'
                AND tablename = 'private_messages') THEN
    ALTER PUBLICATION supabase_realtime DROP TABLE public.private_messages;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_publication_tables
              WHERE pubname = 'supabase_realtime' AND schemaname = 'public'
                AND tablename = 'message_reactions') THEN
    ALTER PUBLICATION supabase_realtime DROP TABLE public.message_reactions;
  END IF;
END;
$do$;

COMMIT;
