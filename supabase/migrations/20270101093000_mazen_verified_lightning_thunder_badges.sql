-- Verified, Lightning and Thunder badges, selectable by Mazen only in the client.
-- Active badge is intentionally unchanged.
alter table public.profiles drop constraint if exists profiles_badge_style_check;
alter table public.profiles add constraint profiles_badge_style_check check (badge_style = any (array[
  'verified','lightning','thunder','moon-keeper','the-master','guardian',
  'dev-neon','dev-spectrum','own-crown',
  'nona-prin-red','nona-prin-own','nona-prin-rose','nona-prin-spectrum',
  'nona-prin-gold','nona-prin-pink','nona-prin-moon','nona-prin-celestial',
  'nona-heart-dev','nona-heart-dev-spectrum','nona-soul-own','none'
]));
