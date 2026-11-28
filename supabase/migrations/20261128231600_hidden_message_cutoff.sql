-- Hide only the messages that existed when Hide was activated.
ALTER TABLE public.mazen_hidden_chats
  ADD COLUMN IF NOT EXISTS hidden_at timestamptz NOT NULL DEFAULT now();

CREATE OR REPLACE FUNCTION public.get_hidden_chat_cutoffs(p_username text)
RETURNS TABLE(username text, hidden_at timestamptz)
LANGUAGE sql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public'
AS $$
  SELECT CASE
    WHEN lower(btrim(h.user_a)) = lower(btrim(p_username)) THEN h.user_b
    ELSE h.user_a
  END AS username,
  h.hidden_at
  FROM public.mazen_hidden_chats h
  WHERE lower(btrim(h.user_a)) = lower(btrim(p_username))
     OR lower(btrim(h.user_b)) = lower(btrim(p_username));
$$;

CREATE OR REPLACE FUNCTION public.hide_private_chat(p_actor text, p_target text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path TO 'pg_catalog', 'public'
AS $$
DECLARE
  v_target text := btrim(coalesce(p_target, ''));
BEGIN
  IF lower(btrim(coalesce(p_actor, ''))) <> 'mazen'
     OR v_target = ''
     OR lower(v_target) = 'mazen' THEN
    RETURN false;
  END IF;
  INSERT INTO public.mazen_hidden_chats(chat_key, user_a, user_b, hidden_at)
  VALUES (public.mazen_chat_key('Mazen', v_target), 'Mazen', v_target, now())
  ON CONFLICT (chat_key) DO UPDATE SET hidden_at = now();
  RETURN true;
END;
$$;

GRANT EXECUTE ON FUNCTION public.get_hidden_chat_cutoffs(text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.hide_private_chat(text, text) TO anon, authenticated;
