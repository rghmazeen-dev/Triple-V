-- New Mazen badge styles (Moon Keeper + 12 more), selectable in Settings.
alter table public.profiles drop constraint if exists profiles_badge_style_check;
alter table public.profiles add constraint profiles_badge_style_check check (badge_style = any (array[
  'moon-keeper','founder','nonas-dev','voids-friend','the-dev','architect',
  'root-access','gatekeeper','heart-owner','king-of-her-heart','storyteller',
  'bouquet-maker','liquid-glass-dev',
  'dev-neon','dev-spectrum','own-crown',
  'nona-prin-red','nona-prin-own','nona-prin-rose','nona-prin-spectrum',
  'nona-prin-gold','nona-prin-pink','nona-prin-moon','nona-prin-celestial',
  'nona-heart-dev','nona-heart-dev-spectrum','nona-soul-own','none'
]));
update public.profiles set badge_style='moon-keeper', updated_at=now() where lower(username)='mazen';
