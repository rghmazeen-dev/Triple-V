-- Triple-V items 7 / 14 / 10 (2027-01-01):
--  7) Faster old-message search (trigram index) + jump-to-message window RPC.
-- 14) Pair indexes so history / older-page / poll stay light as rows grow.
-- 10) Server-stored couple start date for the days-together counter
--     (Mazen/Shuu + Nona only; no date is seeded -- they set it themselves).
--
-- Same gateway pattern as 20261231120000_chat_rpc_gateway.sql: every
-- function derives the actor from the session proof via
-- triple_v_internal.require_chat_actor; the client never supplies its own
-- username as identity. Message tables stay closed to anon/authenticated.

BEGIN;

-- ---------------------------------------------------------------------------
-- 7a. Search + conversation indexes.
-- pg_trgm makes the existing ILIKE '%word%' search use an index instead of
-- scanning every message. Pair indexes serve history/older/poll/search
-- actor filtering. (~43k rows today: plain CREATE INDEX locks writes only
-- briefly; IF NOT EXISTS keeps this re-runnable.)
-- ---------------------------------------------------------------------------
CREATE EXTENSION IF NOT EXISTS pg_trgm WITH SCHEMA extensions;

CREATE INDEX IF NOT EXISTS private_messages_content_trgm_idx
  ON public.private_messages
  USING gin (content extensions.gin_trgm_ops);

CREATE INDEX IF NOT EXISTS private_messages_pair_id_idx
  ON public.private_messages (lower(sender), lower(receiver), id DESC);

CREATE INDEX IF NOT EXISTS private_messages_pair_rev_id_idx
  ON public.private_messages (lower(receiver), lower(sender), id DESC);

-- ---------------------------------------------------------------------------
-- 7b. Search: same RPC, now optionally scoped to one conversation and
-- returning at most 50 rows newest-first. Old 4-arg signature is dropped
-- and replaced by one with a defaulted p_friend, so existing calls keep
-- working unchanged.
-- ---------------------------------------------------------------------------
DROP FUNCTION IF EXISTS public.chat_msg_search(bigint, text, text, integer);

CREATE OR REPLACE FUNCTION public.chat_msg_search(
  p_account_id bigint, p_proof text, p_query text,
  p_limit integer DEFAULT 50, p_friend text DEFAULT NULL)
RETURNS TABLE(id bigint, sender text, receiver text, content text, created_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
  v_query text := btrim(coalesce(p_query, ''));
  v_pattern text;
BEGIN
  IF length(v_query) < 2 THEN RETURN; END IF;
  v_pattern := '%' || replace(replace(replace(v_query, '\', '\\'), '%', '\%'), '_', '\_') || '%';
  RETURN QUERY
  SELECT m.id, m.sender, m.receiver, left(m.content, 4000), m.created_at
    FROM public.private_messages m
   WHERE (lower(m.sender) = lower(v_actor) OR lower(m.receiver) = lower(v_actor))
     AND (p_friend IS NULL
          OR triple_v_internal.chat_pair_match(m.sender, m.receiver, v_actor, p_friend))
     AND m.content ILIKE v_pattern ESCAPE '\'
   ORDER BY m.id DESC
   LIMIT least(greatest(coalesce(p_limit, 50), 1), 50);
END;
$function$;

-- ---------------------------------------------------------------------------
-- 7c. Jump-to-message: a window of messages around a target message, for
-- opening a conversation at an old search result. The target must belong
-- to the actor<->friend pair (and be newer than the hidden-chat cutoff
-- when one is supplied); otherwise zero rows come back, so nothing outside
-- the actor's own conversations can be read through this.
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION public.chat_msg_around(
  p_account_id bigint, p_proof text, p_friend text, p_message_id bigint,
  p_before integer DEFAULT 20, p_after integer DEFAULT 20,
  p_cutoff timestamptz DEFAULT NULL)
RETURNS SETOF public.private_messages
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
  v_before integer := least(greatest(coalesce(p_before, 20), 0), 50);
  v_after  integer := least(greatest(coalesce(p_after, 20), 0), 50);
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM public.private_messages t
     WHERE t.id = p_message_id
       AND triple_v_internal.chat_pair_match(t.sender, t.receiver, v_actor, p_friend)
       AND (p_cutoff IS NULL OR t.created_at > p_cutoff)
  ) THEN
    RETURN;
  END IF;
  RETURN QUERY
  SELECT w.* FROM (
    (SELECT m.* FROM public.private_messages m
      WHERE m.id <= p_message_id
        AND triple_v_internal.chat_pair_match(m.sender, m.receiver, v_actor, p_friend)
        AND (p_cutoff IS NULL OR m.created_at > p_cutoff)
      ORDER BY m.id DESC
      LIMIT v_before + 1)
    UNION ALL
    (SELECT m.* FROM public.private_messages m
      WHERE m.id > p_message_id
        AND triple_v_internal.chat_pair_match(m.sender, m.receiver, v_actor, p_friend)
        AND (p_cutoff IS NULL OR m.created_at > p_cutoff)
      ORDER BY m.id ASC
      LIMIT v_after)
  ) w
  ORDER BY w.id ASC;
END;
$function$;

-- ---------------------------------------------------------------------------
-- 10. Couple start date (days-together counter). One canonical row for the
-- Mazen/Shuu + Nona pair, stored server-side so both phones agree. Only
-- those accounts can read or set it; no default date is seeded.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS triple_v_internal.couple_settings (
  pair_key   text PRIMARY KEY,
  start_date date NOT NULL,
  updated_by text,
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
ALTER TABLE triple_v_internal.couple_settings ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON TABLE triple_v_internal.couple_settings
  FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION triple_v_internal.couple_pair_key(
  p_actor text, p_friend text)
RETURNS text
LANGUAGE sql IMMUTABLE
SET search_path TO 'pg_catalog', 'pg_temp'
AS $function$
  SELECT CASE
    WHEN (lower(p_actor) IN ('shuu', 'mazen') AND lower(p_friend) = 'nona')
      OR (lower(p_actor) = 'nona' AND lower(p_friend) IN ('shuu', 'mazen'))
    THEN 'mazen-nona'
    ELSE NULL
  END;
$function$;
REVOKE ALL ON FUNCTION triple_v_internal.couple_pair_key(text, text)
  FROM PUBLIC, anon, authenticated;

CREATE OR REPLACE FUNCTION public.chat_couple_get(
  p_account_id bigint, p_proof text, p_friend text)
RETURNS date
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
  v_key text := triple_v_internal.couple_pair_key(v_actor, p_friend);
  v_date date;
BEGIN
  IF v_key IS NULL THEN RETURN NULL; END IF;
  SELECT c.start_date INTO v_date
    FROM triple_v_internal.couple_settings c
   WHERE c.pair_key = v_key;
  RETURN v_date;
END;
$function$;

CREATE OR REPLACE FUNCTION public.chat_couple_set(
  p_account_id bigint, p_proof text, p_friend text, p_start_date date)
RETURNS date
LANGUAGE plpgsql SECURITY DEFINER
SET search_path TO 'pg_catalog', 'triple_v_internal', 'public', 'pg_temp'
AS $function$
DECLARE
  v_actor text := triple_v_internal.require_chat_actor(p_account_id, p_proof);
  v_key text := triple_v_internal.couple_pair_key(v_actor, p_friend);
BEGIN
  IF v_key IS NULL THEN
    RAISE EXCEPTION 'not_couple_pair' USING ERRCODE = '28000';
  END IF;
  IF p_start_date IS NULL
     OR p_start_date < DATE '2000-01-01'
     OR p_start_date > CURRENT_DATE THEN
    RAISE EXCEPTION 'invalid_start_date' USING ERRCODE = '22023';
  END IF;
  INSERT INTO triple_v_internal.couple_settings (pair_key, start_date, updated_by)
  VALUES (v_key, p_start_date, v_actor)
  ON CONFLICT (pair_key) DO UPDATE
     SET start_date = EXCLUDED.start_date,
         updated_by = EXCLUDED.updated_by,
         updated_at = clock_timestamp();
  RETURN p_start_date;
END;
$function$;

-- ---------------------------------------------------------------------------
-- Grants: execute-only for anon/authenticated, same as the other chat_* RPCs.
-- ---------------------------------------------------------------------------
REVOKE ALL ON FUNCTION
  public.chat_msg_search(bigint, text, text, integer, text),
  public.chat_msg_around(bigint, text, text, bigint, integer, integer, timestamptz),
  public.chat_couple_get(bigint, text, text),
  public.chat_couple_set(bigint, text, text, date)
FROM PUBLIC;

GRANT EXECUTE ON FUNCTION
  public.chat_msg_search(bigint, text, text, integer, text),
  public.chat_msg_around(bigint, text, text, bigint, integer, integer, timestamptz),
  public.chat_couple_get(bigint, text, text),
  public.chat_couple_set(bigint, text, text, date)
TO anon, authenticated;

COMMIT;
