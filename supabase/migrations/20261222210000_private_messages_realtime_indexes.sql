-- Speed up live message sync for large conversations.
-- The chat polls only rows newer than the last seen message; these indexes
-- let Postgres find them without scanning the whole private_messages table.
CREATE INDEX IF NOT EXISTS private_messages_sender_receiver_created_idx
  ON public.private_messages (sender, receiver, created_at DESC);

CREATE INDEX IF NOT EXISTS private_messages_receiver_sender_created_idx
  ON public.private_messages (receiver, sender, created_at DESC);

CREATE INDEX IF NOT EXISTS private_messages_created_at_idx
  ON public.private_messages (created_at DESC);

CREATE INDEX IF NOT EXISTS message_reactions_message_id_idx
  ON public.message_reactions (message_id);

-- Keep private_messages in the Realtime publication (idempotent guard).
DO $$
BEGIN
  IF NOT EXISTS (
    SELECT 1 FROM pg_publication_tables
    WHERE pubname = 'supabase_realtime'
      AND schemaname = 'public'
      AND tablename = 'private_messages'
  ) THEN
    ALTER PUBLICATION supabase_realtime ADD TABLE public.private_messages;
  END IF;
END $$;
