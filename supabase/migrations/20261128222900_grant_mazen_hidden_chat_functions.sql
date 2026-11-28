-- Restore execute privileges for the reversible Mazen-only chat visibility RPCs.
-- The functions themselves enforce that only the Mazen account can mutate visibility.
GRANT EXECUTE ON FUNCTION public.get_hidden_chat_partners(text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.hide_private_chat(text, text) TO anon, authenticated;
GRANT EXECUTE ON FUNCTION public.unhide_private_chat(text, text) TO anon, authenticated;
