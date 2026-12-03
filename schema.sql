-- =====================================================================
--  SUIVIS RP — ATOME RP
--  Base de données Supabase. À coller en entier dans :
--  Supabase > SQL Editor > New query > Run
--  On peut le relancer sans risque : il ne supprime aucune donnée.
-- =====================================================================

create extension if not exists pg_net;

-- ---------------------------------------------------------------------
-- 1. PROFILS (un par compte Discord connecté)
-- ---------------------------------------------------------------------
create table if not exists public.profils (
  id          uuid primary key references auth.users(id) on delete cascade,
  discord_id  text,
  pseudo      text not null default 'Inconnu',
  avatar_url  text,
  est_staff   boolean not null default false,
  est_admin   boolean not null default false,
  est_fondateur boolean not null default false,
  acces       text not null default 'en_attente',
  cree_le     timestamptz not null default now()
);
alter table public.profils add column if not exists est_fondateur boolean not null default false;
-- Whitelist : un nouveau compte attend d'être accepté par le staff (les comptes déjà là restent acceptés)
alter table public.profils add column if not exists acces text not null default 'accepte';
alter table public.profils alter column acces set default 'en_attente';
alter table public.profils drop constraint if exists profils_acces_check;
alter table public.profils add constraint profils_acces_check check (acces in ('en_attente', 'accepte', 'refuse'));

-- ---------------------------------------------------------------------
-- 0. OUTILS : Discord (webhooks rangés dans le coffre Supabase) et journal
-- ---------------------------------------------------------------------
create or replace function public.secret(p_nom text) returns text
language sql stable security definer set search_path = public as $$
  select decrypted_secret from vault.decrypted_secrets where name = p_nom limit 1
$$;
revoke execute on function public.secret(text) from public, anon, authenticated;

create or replace function public.envoyer_discord(p_webhook text, p_corps jsonb) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare url text := public.secret(p_webhook);
begin
  if url is null or url !~ '^https://' then return; end if;
  begin
    perform net.http_post(url := url, body := p_corps, headers := '{"Content-Type": "application/json"}'::jsonb);
  exception when others then
    raise warning 'Notification Discord impossible : %', sqlerrm;
  end;
end $$;
revoke execute on function public.envoyer_discord(text, jsonb) from public, anon, authenticated;

create or replace function public.lien_suivi(p_suivi uuid) returns text
language sql stable security definer set search_path = public as $$
  select case when public.secret('site_url') like 'https://%' then rtrim(public.secret('site_url'), '/') || '/#/suivi/' || p_suivi end
$$;
revoke execute on function public.lien_suivi(uuid) from public, anon, authenticated;

-- Message dans le salon staff (nouveau compte, nouveau suivi, suivi corrigé, validation à confirmer)
create or replace function public.prevenir_staff(p_titre text, p_texte text, p_url text, p_couleur integer) returns void
language plpgsql security definer set search_path = public as $$
declare role_staff text := public.secret('discord_role_staff');
begin
  perform public.envoyer_discord('discord_webhook_staff', jsonb_strip_nulls(jsonb_build_object(
    'content', case when role_staff ~ '^[0-9]+$' then '<@&' || role_staff || '>' end,
    'allowed_mentions', jsonb_build_object('roles', case when role_staff ~ '^[0-9]+$' then jsonb_build_array(role_staff) else '[]'::jsonb end),
    'embeds', jsonb_build_array(jsonb_build_object('title', left(p_titre, 250), 'description', left(p_texte, 1000), 'url', p_url,
      'color', p_couleur, 'footer', jsonb_build_object('text', 'Suivis RP · Atome RP'))))));
end $$;
revoke execute on function public.prevenir_staff(text, text, text, integer) from public, anon, authenticated;

-- Message qui mentionne le joueur (correction demandée, refus, réponse du staff)
create or replace function public.prevenir_joueur(p_suivi uuid, p_titre text, p_texte text, p_couleur integer) returns void
language plpgsql security definer set search_path = public as $$
declare
  j public.profils%rowtype;
  hook text := case when public.secret('discord_webhook_joueurs') like 'https://%' then 'discord_webhook_joueurs' else 'discord_webhook' end;
begin
  select pr.* into j from public.suivis s join public.personnages p on p.id = s.personnage_id join public.profils pr on pr.id = p.joueur_id where s.id = p_suivi;
  if j.discord_id is null then return; end if;
  perform public.envoyer_discord(hook, jsonb_strip_nulls(jsonb_build_object(
    'content', '<@' || j.discord_id || '>',
    'allowed_mentions', jsonb_build_object('users', jsonb_build_array(j.discord_id)),
    'embeds', jsonb_build_array(jsonb_build_object('title', left(p_titre, 250), 'description', left(p_texte, 1000), 'url', public.lien_suivi(p_suivi),
      'color', p_couleur, 'footer', jsonb_build_object('text', 'Suivis RP · Atome RP'))))));
  perform set_config('suivis.interne', '1', true);
  update public.suivis set notif_le = now() where id = p_suivi;
  perform set_config('suivis.interne', '', true);
end $$;
revoke execute on function public.prevenir_joueur(uuid, text, text, integer) from public, anon, authenticated;

-- Journal des actions importantes (grades, accès, réglages), lisible par les admins
create table if not exists public.journal (
  id      bigint generated always as identity primary key,
  acteur  uuid references public.profils(id) on delete set null,
  action  text not null,
  cible   text not null default '',
  details text not null default '',
  cree_le timestamptz not null default now()
);
create index if not exists journal_date on public.journal (cree_le desc);
create or replace function public.noter(p_action text, p_cible text, p_details text) returns void
language sql security definer set search_path = public as $$
  insert into public.journal (acteur, action, cible, details) values (auth.uid(), p_action, left(coalesce(p_cible, ''), 200), left(coalesce(p_details, ''), 500))
$$;
revoke execute on function public.noter(text, text, text) from public, anon, authenticated;

-- Crée ou met à jour le profil à partir des infos Discord
create or replace function public.synchro_profil() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  m jsonb := coalesce(new.raw_user_meta_data, '{}'::jsonb);
  nom text := coalesce(nullif(m->'custom_claims'->>'global_name', ''),
                       nullif(m->>'full_name', ''),
                       nullif(m->>'name', ''),
                       'Inconnu');
begin
  insert into public.profils (id, discord_id, pseudo, avatar_url)
  values (new.id, m->>'provider_id', left(nom, 60), m->>'avatar_url')
  on conflict (id) do update
    set discord_id = excluded.discord_id,
        pseudo     = excluded.pseudo,
        avatar_url = excluded.avatar_url;
  if tg_op = 'INSERT' then
    perform public.prevenir_staff('Nouveau compte en attente d''accès', left(nom, 60) || ' s''est connecté au site. Accepte-le dans la page « Accès » s''il est whitelisté.', null, 13936458);
  end if;
  return new;
end $$;

drop trigger if exists profil_creation on auth.users;
create trigger profil_creation
  after insert or update of raw_user_meta_data on auth.users
  for each row execute function public.synchro_profil();

-- Petits outils utilisés par les règles de sécurité
-- Grades : Fondateur (toi) > Admin > Staff > Joueur
create or replace function public.est_staff() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select est_staff or est_admin or est_fondateur from public.profils where id = auth.uid()), false)
$$;

create or replace function public.est_admin() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select est_admin or est_fondateur from public.profils where id = auth.uid()), false)
$$;

create or replace function public.est_accepte() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select acces = 'accepte' or est_staff or est_admin or est_fondateur from public.profils where id = auth.uid()), false)
$$;

create or replace function public.est_fondateur() returns boolean
language sql stable security definer set search_path = public as $$
  select coalesce((select est_fondateur from public.profils where id = auth.uid()), false)
$$;

-- ---------------------------------------------------------------------
-- 2. PERSONNAGES (le dossier de chaque perso)
-- ---------------------------------------------------------------------
create table if not exists public.personnages (
  id         uuid primary key default gen_random_uuid(),
  joueur_id  uuid not null default auth.uid() references public.profils(id) on delete cascade,
  prenom     text not null check (char_length(btrim(prenom)) between 1 and 40),
  clan       text not null default '' check (char_length(clan) <= 40),
  village    text not null check (village in ('Suna', 'Konoha')),
  grade      text not null default 'Academy Student' check (char_length(grade) <= 40),
  resume     text not null default '' check (char_length(resume) <= 4000),
  etat       text not null default 'actif',
  portrait   text not null default '',
  cree_le    timestamptz not null default now(),
  maj_le     timestamptz not null default now()
);
create index if not exists personnages_joueur on public.personnages (joueur_id);
alter table public.personnages add column if not exists etat text not null default 'actif';
alter table public.personnages add column if not exists portrait text not null default '';
alter table public.personnages drop constraint if exists personnages_etat_check;
alter table public.personnages add constraint personnages_etat_check check (etat in ('actif', 'mort', 'retire'));

create table if not exists public.historique_grades (
  id            bigint generated always as identity primary key,
  personnage_id uuid not null references public.personnages(id) on delete cascade,
  ancien        text,
  nouveau       text not null,
  par           uuid references public.profils(id) on delete set null,
  cree_le       timestamptz not null default now()
);
create index if not exists historique_grades_perso on public.historique_grades (personnage_id, id);

create or replace function public.noter_grade() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if coalesce(current_setting('suivis.renommage', true), '') = '1' then return new; end if;
  if tg_op = 'INSERT' or new.grade is distinct from old.grade then
    insert into public.historique_grades (personnage_id, ancien, nouveau, par)
    values (new.id, case when tg_op = 'UPDATE' then old.grade end, new.grade, auth.uid());
  end if;
  return new;
end $$;
drop trigger if exists personnage_grade on public.personnages;
create trigger personnage_grade after insert or update of grade on public.personnages
  for each row execute function public.noter_grade();

-- Un joueur ne peut pas changer seul son grade, son village ni le propriétaire
create or replace function public.protege_personnage() returns trigger
language plpgsql set search_path = public as $$
begin
  if not public.est_staff() then
    new.joueur_id := old.joueur_id;
    new.grade     := old.grade;
    new.village   := old.village;
    new.etat      := old.etat;
  end if;
  if new.portrait is distinct from old.portrait and new.portrait <> ''
     and split_part(new.portrait, '/', 1) <> new.joueur_id::text then
    raise exception 'Portrait invalide.';
  end if;
  new.id      := old.id;
  new.cree_le := old.cree_le;
  new.maj_le  := now();
  return new;
end $$;

drop trigger if exists personnage_protection on public.personnages;
create trigger personnage_protection before update on public.personnages
  for each row execute function public.protege_personnage();

-- Création d'un dossier par un joueur : grade de la liste (Kage réservé au staff), 10 dossiers au maximum
create or replace function public.controle_personnage() returns trigger
language plpgsql set search_path = public as $$
begin
  if public.est_staff() then return new; end if;
  new.etat := 'actif';
  if new.grade <> all (public.grades_valides(true)) then
    raise exception 'Grade non autorisé. Ce grade est donné par le staff.';
  end if;
  if (select count(*) from public.personnages where joueur_id = new.joueur_id) >= 10 then
    raise exception 'Limite atteinte : 10 dossiers par joueur.';
  end if;
  return new;
end $$;
drop trigger if exists personnage_controle on public.personnages;
create trigger personnage_controle before insert on public.personnages
  for each row execute function public.controle_personnage();

-- Nouveau dossier créé par un joueur : le staff vérifie le grade déclaré
create or replace function public.nouveau_personnage() returns trigger
language plpgsql security definer set search_path = public as $$
declare u text := public.secret('site_url');
begin
  if public.est_staff() then return new; end if;
  perform public.prevenir_staff('Nouveau dossier : ' || btrim(new.prenom || ' ' || new.clan),
    new.village || ' · grade déclaré : ' || new.grade || ' · joueur : ' || coalesce((select pseudo from public.profils where id = new.joueur_id), '?'),
    case when u like 'https://%' then rtrim(u, '/') || '/#/dossier/' || new.id end, 9853672);
  return new;
end $$;
drop trigger if exists personnage_nouveau on public.personnages;
create trigger personnage_nouveau after insert on public.personnages
  for each row execute function public.nouveau_personnage();

-- ---------------------------------------------------------------------
-- 2 bis. CATÉGORIES DE SUIVI ET CLANS (modifiables par les admins dans « Réglages »)
-- ---------------------------------------------------------------------
create table if not exists public.categories (
  code        text primary key check (code ~ '^[a-z0-9_]{2,30}$'),
  nom         text not null check (char_length(btrim(nom)) between 2 and 40),
  aide        text not null default '' check (char_length(aide) <= 120),
  icone       text not null default 'parchemin' check (icone ~ '^[a-zA-Z_]{2,20}$'),
  champ       text not null default '' check (char_length(champ) <= 40),
  avec_rang   boolean not null default false,
  monte_grade boolean not null default false,
  actif       boolean not null default true,
  ordre       integer not null default 100,
  consigne    text not null default '',
  min_recit   integer not null default 20,
  captures_min integer not null default 0,
  cree_le     timestamptz not null default now()
);
alter table public.categories add column if not exists consigne text not null default '';
alter table public.categories add column if not exists min_recit integer not null default 20;
alter table public.categories add column if not exists captures_min integer not null default 0;
alter table public.categories drop constraint if exists categories_exigences_check;
alter table public.categories add constraint categories_exigences_check
  check (char_length(consigne) <= 800 and min_recit between 20 and 5000 and captures_min between 0 and 6);
insert into public.categories (code, nom, aide, icone, champ, avec_rang, monte_grade, ordre, consigne, min_recit) values
  ('entrainement', 'Entraînement', 'Apprendre ou améliorer une technique', 'entrainement', 'Technique travaillée', false, false, 10,
   'Dis où et avec qui ton personnage s''entraîne, combien de temps, ce qu''il rate et ce qu''il réussit. Une technique s''apprend en plusieurs séances.', 200),
  ('mission', 'Mission', 'Compte rendu d''une mission RP', 'mission', '', true, false, 20,
   'Indique qui a donné la mission, l''équipe, le déroulé et le retour au village.', 200),
  ('grade', 'Montée de grade', 'Passer au grade supérieur', 'grade', '', false, true, 30,
   'Explique ce que ton personnage a accompli depuis son dernier grade (missions, entraînements) et qui appuie sa demande en RP.', 200),
  ('scene', 'Scène RP', 'Une scène importante pour ton perso', 'scene', '', false, false, 40,
   'Raconte la scène et ce qu''elle change pour ton personnage.', 100),
  ('attaque', 'Création d''attaque', 'Proposer une nouvelle technique', 'attaque', 'Nom de l''attaque', true, false, 50,
   'Décris la technique (effet, portée, coût en chakra, faiblesses) et comment ton personnage l''a mise au point.', 300),
  ('science', 'Scientifique', 'Recherche, expérience, découverte', 'science', 'Sujet de recherche', false, false, 60,
   'Explique la recherche, la méthode, les essais ratés et ce que ton personnage découvre.', 200),
  ('outil', 'Création d''outil', 'Fabriquer une arme, un objet, un outil', 'outil', 'Nom de l''outil', false, false, 70,
   'Décris l''objet, les matériaux, qui l''a fabriqué et à quoi il sert.', 150),
  ('trame', 'Trame', 'Une histoire RP sur plusieurs scènes', 'trame', 'Nom de la trame', false, false, 80,
   'Présente la trame, les personnages impliqués et les prochaines étapes.', 200)
on conflict (code) do nothing;

create table if not exists public.clans (
  nom     text primary key check (char_length(btrim(nom)) between 2 and 30),
  village text not null default '' check (village in ('', 'Suna', 'Konoha')),
  actif   boolean not null default true,
  ordre   integer not null default 100
);
insert into public.clans (nom, ordre) values
  ('Uchiha', 10), ('Hyûga', 20), ('Senju', 30), ('Nara', 40), ('Inuzuka', 50),
  ('Hoshi', 60), ('Chinoike', 70), ('Jishaku', 80), ('Shirogane', 90)
on conflict (nom) do nothing;


-- ---------------------------------------------------------------------
-- Réglages du site modifiables par les admins : textes de l'accueil,
-- liste des grades, liste des villages, image de fond
-- ---------------------------------------------------------------------
create table if not exists public.parametres (
  cle         text primary key check (cle in ('accueil', 'grades', 'villages', 'fond')),
  valeur      jsonb not null,
  modifie_le  timestamptz not null default now(),
  modifie_par uuid references public.profils(id) on delete set null
);
insert into public.parametres (cle, valeur) values
  ('grades', '[{"nom":"Academy Student"},{"nom":"Genin Novice"},{"nom":"Genin"},{"nom":"Genin Confirmé"},{"nom":"Chuunin Novice"},{"nom":"Chuunin"},{"nom":"Chuunin Confirmé"},{"nom":"Tokubetsu Jonin"},{"nom":"Jonin"},{"nom":"Elite Jonin"},{"nom":"Kage","staff":true}]'),
  ('villages', '[{"nom":"Suna","icone":"Suna"},{"nom":"Konoha","icone":"Konoha"}]'),
  ('accueil', '{"titre":"Le registre des suivis RP","phrase":"Les dossiers de tes personnages, tes suivis et tes échanges avec le staff, réunis au même endroit.","cartes":[{"icone":"registre","titre":"Dossiers","texte":"Un dossier par personnage : clan, village et grade."},{"icone":"parchemin","titre":"Suivis RP","texte":"Entraînements, missions, attaques, trames… le staff relit et valide."},{"icone":"sablier","titre":"Suivi en direct","texte":"Discute avec le staff et vois où en est chaque demande."}]}'),
  ('fond', '{"url":""}')
on conflict (cle) do nothing;

create or replace function public.villages_valides() returns text[]
language sql stable security definer set search_path = public as $$
  select coalesce((select array_agg(v->>'nom') from public.parametres p, jsonb_array_elements(p.valeur) v where p.cle = 'villages'),
                  array['Suna', 'Konoha']);
$$;
create or replace function public.grades_valides(p_joueur boolean default false) returns text[]
language sql stable security definer set search_path = public as $$
  select coalesce((select array_agg(v->>'nom') from public.parametres p, jsonb_array_elements(p.valeur) v
                   where p.cle = 'grades' and (not p_joueur or not coalesce((v->>'staff')::boolean, false))),
                  array['Academy Student']);
$$;

-- contrôle de chaque réglage avant enregistrement
create or replace function public.avant_parametre() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  v jsonb := new.valeur; e jsonb; noms text[]; n text; c int;
  max_liste int := 10; max_nom int := 30;
begin
  new.cle := old.cle;
  if new.cle = 'grades' then max_liste := 40; max_nom := 40; end if;
  if new.cle in ('grades', 'villages') then
    if jsonb_typeof(v) <> 'array' or jsonb_array_length(v) < 1 or jsonb_array_length(v) > max_liste then
      raise exception 'Liste vide ou trop longue.';
    end if;
    noms := array[]::text[];
    for e in select * from jsonb_array_elements(v) loop
      n := btrim(coalesce(e->>'nom', ''));
      if char_length(n) < 2 or char_length(n) > max_nom then
        raise exception 'Nom trop court ou trop long : « % ».', n;
      end if;
      if lower(n) = any (select lower(x) from unnest(noms) x) then raise exception 'Le nom « % » est en double.', n; end if;
      if new.cle = 'villages' and char_length(coalesce(e->>'icone', '')) > 30 then raise exception 'Icône invalide.'; end if;
      noms := noms || n;
    end loop;
    -- on ne retire pas un grade ou un village encore utilisé
    if new.cle = 'villages' then
      select village, count(*) into n, c from public.personnages where village <> all (noms) group by village limit 1;
      if n is not null then raise exception 'Le village « % » est encore utilisé par % dossier(s). Renomme-le plutôt.', n, c; end if;
      select village into n from public.clans where village <> '' and village <> all (noms) limit 1;
      if n is not null then raise exception 'Des clans sont rattachés au village « % ». Change-les d''abord.', n; end if;
    else
      select grade, count(*) into n, c from public.personnages where grade <> all (noms) group by grade limit 1;
      if n is not null then raise exception 'Le grade « % » est encore utilisé par % dossier(s). Renomme-le plutôt.', n, c; end if;
    end if;
  elsif new.cle = 'accueil' then
    if char_length(coalesce(v->>'titre', '')) not between 2 and 80 or char_length(coalesce(v->>'phrase', '')) > 300
       or jsonb_typeof(v->'cartes') <> 'array' or jsonb_array_length(v->'cartes') <> 3 then
      raise exception 'Textes de l''accueil invalides.';
    end if;
    for e in select * from jsonb_array_elements(v->'cartes') loop
      if char_length(coalesce(e->>'titre', '')) not between 1 and 40 or char_length(coalesce(e->>'texte', '')) > 160
         or char_length(coalesce(e->>'icone', '')) > 30 then
        raise exception 'Carte de l''accueil invalide.';
      end if;
    end loop;
  elsif new.cle = 'fond' then
    if coalesce(v->>'url', '') <> '' and (v->>'url' !~ '^https://[^\s"''<>]+$' or char_length(v->>'url') > 500) then
      raise exception 'Adresse d''image invalide.';
    end if;
  end if;
  new.modifie_le := now();
  new.modifie_par := auth.uid();
  if coalesce(current_setting('suivis.renommage', true), '') = '1' then return new; end if;
  perform public.noter('parametre_modifie', case new.cle when 'accueil' then 'Textes de l''accueil' when 'grades' then 'Liste des grades'
                                                         when 'villages' then 'Liste des villages' else 'Image de fond' end, '');
  return new;
end $$;
drop trigger if exists parametre_controle on public.parametres;
create trigger parametre_controle before update on public.parametres
  for each row execute function public.avant_parametre();

-- Renommer un grade ou un village partout (dossiers, clans, historique) sans compter de promotion
create or replace function public.renommer(p_type text, p_ancien text, p_nouveau text) returns void
language plpgsql security definer set search_path = public as $$
declare
  v_nouveau text := btrim(p_nouveau);
  v_cle text := case p_type when 'grade' then 'grades' when 'village' then 'villages' end;
begin
  if not public.est_admin() then raise exception 'Réservé aux admins.'; end if;
  if v_cle is null then raise exception 'Type inconnu.'; end if;
  if v_nouveau = p_ancien then return; end if;
  if exists (select 1 from public.parametres p, jsonb_array_elements(p.valeur) v where p.cle = v_cle and lower(v->>'nom') = lower(v_nouveau)) then
    raise exception '« % » existe déjà.', v_nouveau;
  end if;
  if not exists (select 1 from public.parametres p, jsonb_array_elements(p.valeur) v where p.cle = v_cle and v->>'nom' = p_ancien) then
    raise exception '« % » n''existe pas.', p_ancien;
  end if;
  perform set_config('suivis.renommage', '1', true);
  -- 1. la liste (on ajoute le nouveau nom à côté de l'ancien, le temps de tout déplacer)
  update public.parametres set valeur = (
    select jsonb_agg(case when v->>'nom' = p_ancien then v || jsonb_build_object('nom', v_nouveau) else v end order by o)
      || jsonb_build_array(jsonb_build_object('nom', p_ancien))
      from jsonb_array_elements(valeur) with ordinality as t(v, o))
   where parametres.cle = v_cle;
  -- 2. les données
  if p_type = 'grade' then
    update public.personnages set grade = v_nouveau where grade = p_ancien;
    update public.suivis set grade_vise = v_nouveau where grade_vise = p_ancien;
    update public.historique_grades set nouveau = v_nouveau where historique_grades.nouveau = p_ancien;
    update public.historique_grades set ancien = v_nouveau where ancien = p_ancien;
  else
    update public.personnages set village = v_nouveau where village = p_ancien;
    update public.clans set village = v_nouveau where village = p_ancien;
  end if;
  -- 3. on retire l'ancien nom de la liste
  update public.parametres set valeur = (
    select jsonb_agg(v order by o) from jsonb_array_elements(valeur) with ordinality as t(v, o) where v->>'nom' <> p_ancien)
   where parametres.cle = v_cle;
  perform set_config('suivis.renommage', '', true);
  perform public.noter('renommage', p_ancien || ' → ' || v_nouveau, case p_type when 'grade' then 'grade' else 'village' end);
end $$;

-- le village d'un dossier ou d'un clan doit être dans la liste
alter table public.personnages drop constraint if exists personnages_village_check;
alter table public.clans drop constraint if exists clans_village_check;
create or replace function public.controle_village() returns trigger
language plpgsql set search_path = public as $$
begin
  if tg_table_name = 'clans' and new.village = '' then return new; end if;
  if new.village <> all (public.villages_valides()) then
    raise exception 'Village inconnu : « % ».', new.village;
  end if;
  return new;
end $$;
drop trigger if exists personnage_village on public.personnages;
create trigger personnage_village before insert or update of village on public.personnages
  for each row execute function public.controle_village();
drop trigger if exists clan_village on public.clans;
create trigger clan_village before insert or update of village on public.clans
  for each row execute function public.controle_village();

-- Emblème de clan : une petite image (webp, png ou jpeg) rangée directement dans la table
alter table public.clans add column if not exists embleme text;
alter table public.clans drop constraint if exists clans_embleme_ok;
alter table public.clans add constraint clans_embleme_ok check (
  embleme is null or (char_length(embleme) <= 200000 and embleme ~ '^data:image/(webp|png|jpeg);base64,[A-Za-z0-9+/=]+$'));
update public.clans set embleme = 'data:image/webp;base64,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'
 where nom = 'Hyûga' and embleme is null;
update public.clans set embleme = 'data:image/webp;base64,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'
 where nom = 'Jishaku' and embleme is null;
update public.clans set embleme = 'data:image/webp;base64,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'
 where nom = 'Chinoike' and embleme is null;
update public.clans set embleme = 'data:image/webp;base64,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'
 where nom = 'Shirogane' and embleme is null;
update public.clans set embleme = 'data:image/webp;base64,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'
 where nom = 'Senju' and embleme is null;
update public.clans set embleme = 'data:image/webp;base64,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'
 where nom = 'Nara' and embleme is null;

-- Le code d'une catégorie ne change jamais, et seule « Montée de grade » change le grade du dossier
create or replace function public.protege_categorie() returns trigger
language plpgsql set search_path = public as $$
begin
  if tg_op = 'UPDATE' then
    new.code := old.code;
    new.monte_grade := old.monte_grade;
  elsif current_user not in ('postgres', 'supabase_admin') then
    new.monte_grade := false;
  end if;
  return new;
end $$;
drop trigger if exists categorie_protection on public.categories;
create trigger categorie_protection before insert or update on public.categories
  for each row execute function public.protege_categorie();

-- ---------------------------------------------------------------------
-- 3. SUIVIS (entraînement, mission, montée de grade, scène libre)
-- ---------------------------------------------------------------------
create table if not exists public.suivis (
  id                uuid primary key default gen_random_uuid(),
  personnage_id     uuid not null references public.personnages(id) on delete cascade,
  auteur_id         uuid not null default auth.uid() references public.profils(id) on delete cascade,
  genre             text not null references public.categories(code) on update cascade,
  titre             text not null check (char_length(btrim(titre)) between 3 and 120),
  date_scene        date,
  recit             text not null check (char_length(btrim(recit)) between 20 and 20000),
  technique         text not null default '' check (char_length(technique) <= 80),
  rang              text not null default '' check (rang in ('', 'D', 'C', 'B', 'A', 'S')),
  grade_vise        text not null default '' check (char_length(grade_vise) <= 40),
  participants      text not null default '' check (char_length(participants) <= 1000),
  liens             text[] not null default '{}' check (coalesce(array_length(liens, 1), 0) <= 5),
  images            text[] not null default '{}' check (coalesce(array_length(images, 1), 0) <= 6),
  statut            text not null default 'en_attente'
                    check (statut in ('en_attente', 'a_corriger', 'a_confirmer', 'valide', 'refuse')),
  traite_par        uuid references public.profils(id) on delete set null,
  traite_le         timestamptz,
  derniere_activite timestamptz not null default now(),
  dernier_auteur    uuid default auth.uid(),
  soumis_le         timestamptz not null default now(),
  pris_par          uuid references public.profils(id) on delete set null,
  pris_le           timestamptz,
  notif_le          timestamptz,
  cree_le           timestamptz not null default now(),
  maj_le            timestamptz not null default now()
);
alter table public.suivis add column if not exists pris_par uuid references public.profils(id) on delete set null;
alter table public.suivis add column if not exists pris_le timestamptz;
alter table public.suivis add column if not exists notif_le timestamptz;
-- Mise à jour d'une base déjà installée
alter table public.suivis add column if not exists soumis_le timestamptz not null default now();
alter table public.suivis drop constraint if exists suivis_genre_check;
do $$ begin
  alter table public.suivis add constraint suivis_genre_fkey foreign key (genre) references public.categories(code) on update cascade;
exception when duplicate_object then null;
end $$;
alter table public.suivis drop constraint if exists suivis_statut_check;
alter table public.suivis add constraint suivis_statut_check
  check (statut in ('en_attente', 'a_corriger', 'a_confirmer', 'valide', 'refuse'));
create index if not exists suivis_personnage on public.suivis (personnage_id, cree_le desc);
create index if not exists suivis_statut on public.suivis (statut, cree_le);

-- Champs qu'un joueur ne peut pas toucher ; qui a traité et quand
create or replace function public.protege_suivi() returns trigger
language plpgsql set search_path = public as $$
begin
  new.id            := old.id;
  new.cree_le       := old.cree_le;
  new.personnage_id := old.personnage_id;
  new.auteur_id     := old.auteur_id;
  if not public.est_staff() then
    new.traite_par := old.traite_par;
    new.traite_le  := old.traite_le;
    new.pris_par   := old.pris_par;
    new.pris_le    := old.pris_le;
    -- l'ordre de la file et les notifications ne se modifient pas à la main
    if coalesce(current_setting('suivis.interne', true), '') <> '1' then
      new.soumis_le         := old.soumis_le;
      new.notif_le          := old.notif_le;
      new.derniere_activite := old.derniere_activite;
      new.dernier_auteur    := old.dernier_auteur;
    end if;
  end if;
  if new.statut is distinct from old.statut then
    new.pris_par := null;
    new.pris_le  := null;
    -- Double contrôle : la validation d'un staff doit être confirmée par un admin
    if new.statut = 'valide' and not public.est_admin() then
      new.statut := 'a_confirmer';
    end if;
    -- Une décision finale (ou à confirmer) ne peut être changée que par un admin
    if old.statut in ('valide', 'refuse', 'a_confirmer') and not public.est_admin() then
      raise exception 'Seul un admin peut changer cette décision.';
    end if;
    new.derniere_activite := now();
    new.dernier_auteur    := auth.uid();
    if new.statut = 'en_attente' then
      new.soumis_le := now();
    end if;
    if public.est_staff() and new.statut <> 'en_attente' then
      new.traite_par := auth.uid();
      new.traite_le  := now();
    end if;
  end if;
  if new.recit is distinct from old.recit or new.titre is distinct from old.titre
     or new.images is distinct from old.images or new.liens is distinct from old.liens then
    new.maj_le := now();
  end if;
  return new;
end $$;

drop trigger if exists suivi_protection on public.suivis;
create trigger suivi_protection before update on public.suivis
  for each row execute function public.protege_suivi();

-- Exigences de la catégorie (longueur du récit, captures) et limite anti-spam
create or replace function public.controle_suivi() returns trigger
language plpgsql set search_path = public as $$
declare c public.categories%rowtype;
begin
  if public.est_staff() then return new; end if;
  if tg_op = 'INSERT' and (select count(*) from public.suivis
       where auteur_id = new.auteur_id and cree_le > now() - interval '24 hours') >= 10 then
    raise exception 'Limite atteinte : 10 suivis par jour au maximum. Réessaie demain.';
  end if;
  select * into c from public.categories where code = new.genre;
  if tg_op = 'UPDATE' and new.genre is distinct from old.genre and not coalesce(c.actif, false) then
    raise exception 'Cette catégorie n''est plus proposée.';
  end if;
  if found then
    if char_length(btrim(new.recit)) < c.min_recit then
      raise exception 'Pour « % », le récit doit faire au moins % caractères.', c.nom, c.min_recit;
    end if;
    if coalesce(array_length(new.images, 1), 0) < c.captures_min then
      raise exception 'Pour « % », il faut au moins % capture(s).', c.nom, c.captures_min;
    end if;
  end if;
  return new;
end $$;
drop trigger if exists suivi_controle on public.suivis;
create trigger suivi_controle before insert or update of recit, images, genre on public.suivis
  for each row execute function public.controle_suivi();

-- Nouveau suivi : prévenir le salon staff
create or replace function public.nouveau_suivi() returns trigger
language plpgsql security definer set search_path = public as $$
declare p public.personnages%rowtype; c text;
begin
  select * into p from public.personnages where id = new.personnage_id;
  select nom into c from public.categories where code = new.genre;
  perform public.prevenir_staff('Nouveau suivi à relire : ' || new.titre,
    coalesce(c, 'Suivi') || ' · ' || btrim(p.prenom || ' ' || p.clan) || ' · ' || p.village, public.lien_suivi(new.id), 13936458);
  return new;
end $$;
drop trigger if exists suivi_nouveau on public.suivis;
create trigger suivi_nouveau after insert on public.suivis
  for each row execute function public.nouveau_suivi();

-- Le staff « prend » un suivi pour éviter le travail en double
create or replace function public.prendre_suivi(p_suivi uuid, p_prendre boolean) returns void
language plpgsql security invoker set search_path = public as $$
begin
  if not public.est_staff() then raise exception 'Réservé au staff.'; end if;
  if p_prendre then
    update public.suivis set pris_par = auth.uid(), pris_le = now() where id = p_suivi;
  else
    update public.suivis set pris_par = null, pris_le = null
     where id = p_suivi and (pris_par = auth.uid() or public.est_admin());
  end if;
end $$;

-- ---------------------------------------------------------------------
-- 4. MESSAGES (discussion joueur <-> staff sur chaque suivi)
-- ---------------------------------------------------------------------
create table if not exists public.messages (
  id        bigint generated always as identity primary key,
  suivi_id  uuid not null references public.suivis(id) on delete cascade,
  auteur_id uuid default auth.uid() references public.profils(id) on delete set null,
  genre     text not null default 'message' check (genre in ('message', 'correction', 'systeme')),
  contenu   text not null check (char_length(btrim(contenu)) between 1 and 4000),
  cree_le   timestamptz not null default now()
);
create index if not exists messages_suivi on public.messages (suivi_id, id);

-- Chaque message met à jour "dernière activité" (pour les pastilles « nouveau »)
create or replace function public.activite_message() returns trigger
language plpgsql security definer set search_path = public as $$
declare s public.suivis%rowtype;
begin
  if new.genre <> 'systeme' then
    perform set_config('suivis.interne', '1', true);
    update public.suivis
       set derniere_activite = now(), dernier_auteur = new.auteur_id
     where id = new.suivi_id
     returning * into s;
    perform set_config('suivis.interne', '', true);
    if public.est_staff() and (s.notif_le is null or s.notif_le < now() - interval '10 minutes')
       and new.auteur_id is distinct from (select p.joueur_id from public.personnages p where p.id = s.personnage_id) then
      perform public.prevenir_joueur(new.suivi_id, 'Le staff t''a répondu : ' || s.titre, left(new.contenu, 300), 9853672);
    end if;
  end if;
  return new;
end $$;

-- Anti-spam : 20 messages par tranche de 10 minutes pour un joueur
create or replace function public.controle_message() returns trigger
language plpgsql set search_path = public as $$
begin
  if public.est_staff() or new.genre = 'systeme' then return new; end if;
  if (select count(*) from public.messages where auteur_id = new.auteur_id and cree_le > now() - interval '10 minutes') >= 20 then
    raise exception 'Trop de messages d''un coup. Attends quelques minutes.';
  end if;
  return new;
end $$;
drop trigger if exists message_controle on public.messages;
create trigger message_controle before insert on public.messages
  for each row execute function public.controle_message();

drop trigger if exists message_activite on public.messages;
create trigger message_activite after insert on public.messages
  for each row execute function public.activite_message();

-- ---------------------------------------------------------------------
-- 4 bis. TRAVAIL DU STAFF : historique des décisions et notes privées des admins
-- ---------------------------------------------------------------------
create table if not exists public.decisions (
  id            bigint generated always as identity primary key,
  suivi_id      uuid references public.suivis(id) on delete set null,
  staff_id      uuid references public.profils(id) on delete set null,
  titre         text not null default '',
  ancien_statut text not null,
  nouveau_statut text not null,
  delai_s       integer,
  confirmee_par uuid references public.profils(id) on delete set null,
  confirmee_le  timestamptz,
  annulee_par   uuid references public.profils(id) on delete set null,
  annulee_le    timestamptz,
  cree_le       timestamptz not null default now()
);
create index if not exists decisions_staff on public.decisions (staff_id, cree_le desc);
create index if not exists decisions_suivi on public.decisions (suivi_id, id desc);

create table if not exists public.notes_staff (
  id        bigint generated always as identity primary key,
  suivi_id  uuid references public.suivis(id) on delete cascade,
  staff_id  uuid not null references public.profils(id) on delete cascade,
  auteur_id uuid not null default auth.uid() references public.profils(id) on delete cascade,
  contenu   text not null check (char_length(btrim(contenu)) between 1 and 2000),
  cree_le   timestamptz not null default now()
);
create index if not exists notes_staff_staff on public.notes_staff (staff_id, cree_le desc);
create index if not exists notes_staff_suivi on public.notes_staff (suivi_id, id);

-- ---------------------------------------------------------------------
-- 5. CHANGEMENT DE STATUT : message dans l'historique, grade, Discord
-- ---------------------------------------------------------------------
create or replace function public.apres_statut() returns trigger
language plpgsql security definer set search_path = public, extensions as $$
declare
  url      text;
  site     text;
  perso    public.personnages%rowtype;
  joueur   public.profils%rowtype;
  staff    public.profils%rowtype;
  libelle  text;
  corps    jsonb;
  derniere public.decisions%rowtype;
  propose  public.profils%rowtype;
begin
  if new.statut is not distinct from old.statut then
    return new;
  end if;

  -- Ligne d'historique visible dans la discussion
  insert into public.messages (suivi_id, auteur_id, genre, contenu)
  values (new.id, auth.uid(), 'systeme', 'statut:' || new.statut);

  -- Travail du staff : un admin qui confirme ou qui change la décision d'un autre
  if public.est_admin() and old.statut in ('a_corriger', 'a_confirmer', 'valide', 'refuse') then
    select * into derniere from public.decisions
     where suivi_id = new.id and nouveau_statut = old.statut
     order by id desc limit 1;
    if found and derniere.staff_id is distinct from auth.uid() then
      if old.statut = 'a_confirmer' and new.statut = 'valide' then
        update public.decisions set confirmee_par = auth.uid(), confirmee_le = now() where id = derniere.id;
      else
        update public.decisions set annulee_par = auth.uid(), annulee_le = now() where id = derniere.id;
      end if;
    end if;
  end if;
  -- Chaque décision du staff est notée (avec le temps de réponse)
  if public.est_staff() then
    insert into public.decisions (suivi_id, staff_id, titre, ancien_statut, nouveau_statut, delai_s)
    values (new.id, auth.uid(), new.titre, old.statut, new.statut,
            case when old.statut = 'en_attente' then extract(epoch from now() - old.soumis_le)::integer end);
  end if;

  -- Prévenir le joueur (correction, refus) et le staff (suivi corrigé, validation à confirmer)
  if new.statut = 'a_corriger' then
    perform public.prevenir_joueur(new.id, 'Correction demandée : ' || new.titre, 'Le staff te demande de corriger ton suivi. Ouvre-le pour voir quoi changer.', 14713402);
  elsif new.statut = 'refuse' then
    perform public.prevenir_joueur(new.id, 'Suivi refusé : ' || new.titre, 'Ouvre le suivi pour lire la raison.', 14705243);
  elsif new.statut = 'en_attente' and old.statut = 'a_corriger' and not public.est_staff() then
    perform public.prevenir_staff('Suivi corrigé, à relire : ' || new.titre, 'Le joueur a renvoyé son suivi après correction.', public.lien_suivi(new.id), 13936458);
  elsif new.statut = 'a_confirmer' then
    perform public.prevenir_staff('Validation à confirmer : ' || new.titre, 'Un staff a validé ce suivi. Un admin doit confirmer.', public.lien_suivi(new.id), 6465765);
  end if;

  if new.statut <> 'valide' then
    return new;
  end if;

  -- Montée de grade validée : le grade du dossier change tout seul
  if btrim(new.grade_vise) <> '' and exists (select 1 from public.categories c where c.code = new.genre and c.monte_grade) then
    update public.personnages set grade = new.grade_vise where id = new.personnage_id;
  end if;

  -- Message Discord (le webhook est rangé dans le coffre Supabase, jamais dans le site)
  site := public.secret('site_url');

  select * into perso  from public.personnages where id = new.personnage_id;
  select * into joueur from public.profils where id = perso.joueur_id;
  select * into staff  from public.profils where id = coalesce(new.traite_par, auth.uid());
  if old.statut = 'a_confirmer' then
    select p.* into propose from public.decisions d join public.profils p on p.id = d.staff_id
     where d.suivi_id = new.id and d.nouveau_statut = 'a_confirmer' order by d.id desc limit 1;
  end if;

  select nom into libelle from public.categories where code = new.genre;
  libelle := coalesce(libelle, 'Suivi');

  corps := jsonb_strip_nulls(jsonb_build_object(
    'content', case when joueur.discord_id is not null then '<@' || joueur.discord_id || '>' end,
    'allowed_mentions', jsonb_build_object(
      'users', case when joueur.discord_id is not null then jsonb_build_array(joueur.discord_id) else '[]'::jsonb end),
    'embeds', jsonb_build_array(jsonb_build_object(
      'title', left('Suivi validé : ' || new.titre, 250),
      'url', case when site is not null and site like 'https://%' then rtrim(site, '/') || '/#/suivi/' || new.id end,
      'description', btrim(perso.prenom || ' ' || perso.clan) || ' · ' || perso.village,
      'color', 9853672,
      'fields', jsonb_build_array(
        jsonb_build_object('name', 'Type', 'value', libelle, 'inline', true),
        jsonb_build_object('name', 'Validé par', 'value', coalesce(propose.pseudo, staff.pseudo, 'Staff'), 'inline', true)
      ) || case when propose.id is not null and propose.id is distinct from staff.id
                then jsonb_build_array(jsonb_build_object('name', 'Confirmé par', 'value', coalesce(staff.pseudo, 'Admin'), 'inline', true))
                else '[]'::jsonb end
        || case when btrim(new.grade_vise) <> ''
                then jsonb_build_array(jsonb_build_object('name', 'Nouveau grade', 'value', new.grade_vise, 'inline', true))
                else '[]'::jsonb end,
      'footer', jsonb_build_object('text', 'Suivis RP · Atome RP'),
      'timestamp', to_char(now() at time zone 'utc', 'YYYY-MM-DD"T"HH24:MI:SS"Z"')
    ))
  ));

  perform public.envoyer_discord('discord_webhook', corps);
  return new;
end $$;

drop trigger if exists suivi_statut on public.suivis;
create trigger suivi_statut after update of statut on public.suivis
  for each row execute function public.apres_statut();

-- ---------------------------------------------------------------------
-- 6. ACTIONS (appelées par le site)
-- ---------------------------------------------------------------------

-- Le staff valide / demande des corrections / refuse, avec une note
create or replace function public.traiter_suivi(p_suivi uuid, p_statut text, p_note text default '')
returns void language plpgsql security invoker set search_path = public as $$
declare
  note text := btrim(coalesce(p_note, ''));
begin
  if not public.est_staff() then
    raise exception 'Réservé au staff.';
  end if;
  if p_statut not in ('en_attente', 'a_corriger', 'a_confirmer', 'valide', 'refuse') then
    raise exception 'Statut inconnu.';
  end if;
  if p_statut in ('a_corriger', 'refuse') and note = '' then
    raise exception 'Écris ce qu''il faut corriger ou pourquoi c''est refusé.';
  end if;
  if p_statut = 'a_confirmer' then
    p_statut := 'valide';
  end if;
  update public.suivis set statut = p_statut where id = p_suivi;
  if not found then
    raise exception 'Suivi introuvable.';
  end if;
  if note <> '' then
    insert into public.messages (suivi_id, genre, contenu)
    values (p_suivi, case when p_statut = 'a_corriger' then 'correction' else 'message' end, left(note, 4000));
  end if;
end $$;

-- L'admin donne ou retire le rôle staff
-- Les admins (et le fondateur) donnent ou retirent le grade Staff
create or replace function public.definir_staff(p_profil uuid, p_valeur boolean)
returns void language plpgsql security definer set search_path = public as $$
declare cible public.profils%rowtype;
begin
  if not public.est_admin() then
    raise exception 'Réservé aux admins.';
  end if;
  select * into cible from public.profils where id = p_profil;
  if not found then raise exception 'Membre introuvable.'; end if;
  if p_profil = auth.uid() then
    raise exception 'Tu ne peux pas changer ton propre grade.';
  end if;
  if cible.est_admin or cible.est_fondateur then
    raise exception 'Ce membre est admin : seul le fondateur peut changer son grade.';
  end if;
  update public.profils set est_staff = p_valeur, acces = case when p_valeur then 'accepte' else acces end where id = p_profil;
  perform public.noter(case when p_valeur then 'staff_donne' else 'staff_retire' end, cible.pseudo, '');
end $$;

-- Le staff accepte ou refuse l'accès d'un compte (whitelist)
create or replace function public.definir_acces(p_profil uuid, p_acces text)
returns void language plpgsql security definer set search_path = public as $$
declare cible public.profils%rowtype;
begin
  if not public.est_staff() then raise exception 'Réservé au staff.'; end if;
  if p_acces not in ('en_attente', 'accepte', 'refuse') then raise exception 'Accès inconnu.'; end if;
  select * into cible from public.profils where id = p_profil;
  if not found then raise exception 'Membre introuvable.'; end if;
  if cible.est_staff or cible.est_admin or cible.est_fondateur then raise exception 'Ce membre fait partie du staff.'; end if;
  update public.profils set acces = p_acces where id = p_profil;
  perform public.noter('acces', cible.pseudo, p_acces);
end $$;

-- Noms des personnages (pour choisir les joueurs présents), visibles par les comptes acceptés
create or replace function public.noms_personnages() returns table (nom text, village text)
language sql stable security definer set search_path = public as $$
  select distinct btrim(prenom || ' ' || clan), village from public.personnages
   where etat = 'actif' and public.est_accepte() order by 1
$$;

-- Seul le fondateur donne ou retire le grade Admin
create or replace function public.definir_admin(p_profil uuid, p_valeur boolean)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.est_fondateur() then
    raise exception 'Seul le fondateur peut nommer des admins.';
  end if;
  if p_profil = auth.uid() then
    raise exception 'Tu ne peux pas changer ton propre grade.';
  end if;
  if p_valeur then
    update public.profils set est_admin = true, est_staff = true, acces = 'accepte' where id = p_profil and not est_fondateur;
  else
    update public.profils set est_admin = false where id = p_profil and not est_fondateur;
  end if;
  perform public.noter(case when p_valeur then 'admin_donne' else 'admin_retire' end, (select pseudo from public.profils where id = p_profil), '');
end $$;

-- Journal des réglages
create or replace function public.journal_reglages() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_table_name = 'categories' then
    perform public.noter(case when tg_op = 'INSERT' then 'categorie_creee' else 'categorie_modifiee' end, new.nom, case when new.actif then '' else 'masquée' end);
  elsif tg_table_name = 'clans' then
    perform public.noter(case when tg_op = 'INSERT' then 'clan_ajoute' else 'clan_modifie' end, new.nom, case when new.actif then new.village else 'masqué' end);
  elsif tg_table_name = 'personnages' then
    perform public.noter('etat_personnage', btrim(new.prenom || ' ' || new.clan), new.etat);
  end if;
  return new;
end $$;
drop trigger if exists categorie_journal on public.categories;
create trigger categorie_journal after insert or update on public.categories
  for each row when (auth.uid() is not null) execute function public.journal_reglages();
drop trigger if exists clan_journal on public.clans;
create trigger clan_journal after insert or update on public.clans
  for each row when (auth.uid() is not null) execute function public.journal_reglages();
drop trigger if exists personnage_journal on public.personnages;
create trigger personnage_journal after update of etat on public.personnages
  for each row when (old.etat is distinct from new.etat) execute function public.journal_reglages();

-- Dossier supprimé par un admin (perso wipe) : une ligne dans le journal
-- (pas quand un joueur supprime son propre compte : là, rien de nominatif ne reste)
create or replace function public.journal_suppression_perso() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if coalesce(current_setting('suivis.suppression', true), '') <> '1' then
    perform public.noter('personnage_supprime', btrim(old.prenom || ' ' || old.clan), old.village || ' · ' || old.grade);
  end if;
  return old;
end $$;
drop trigger if exists personnage_suppression on public.personnages;
create trigger personnage_suppression after delete on public.personnages
  for each row when (auth.uid() is not null) execute function public.journal_suppression_perso();

-- Réponses rapides du staff (réglables par les admins)
create table if not exists public.modeles (
  id     bigint generated always as identity primary key,
  titre  text not null check (char_length(btrim(titre)) between 2 and 60),
  texte  text not null check (char_length(btrim(texte)) between 2 and 1000),
  ordre  integer not null default 100
);
insert into public.modeles (titre, texte, ordre)
select * from (values
  ('Récit trop court', 'Ton récit est trop court pour qu''on puisse valider. Développe la scène : où, avec qui, ce qui se passe et ce que ton personnage en retire.', 10),
  ('Il manque des preuves', 'Il manque une preuve de la scène (capture ou vidéo). Ajoute-la puis renvoie le suivi.', 20),
  ('Personnes à préciser', 'Précise les personnages présents (noms RP), pour qu''on puisse vérifier la scène.', 30),
  ('Pas cohérent avec le lore', 'Ce que tu décris n''est pas cohérent avec le lore du serveur. Relis les règles de ton clan ou de ton village et adapte ton récit.', 40)
) as v(titre, texte, ordre)
where not exists (select 1 from public.modeles);

-- Pages de texte modifiables par les admins (le règlement des suivis)
create table if not exists public.pages (
  code        text primary key check (code in ('reglement')),
  contenu     text not null default '' check (char_length(contenu) <= 20000),
  modifie_le  timestamptz not null default now(),
  modifie_par uuid references public.profils(id) on delete set null
);
insert into public.pages (code, contenu) values ('reglement', '## Avant de déposer
- Un suivi raconte une scène ou une période précise de ton personnage, jouée en RP sur le serveur.
- Ce que tu racontes doit avoir eu lieu en jeu : les captures servent de preuve.
- Choisis la bonne catégorie et lis sa consigne (elles sont listées plus bas).
- Garde le même temps (passé ou présent) du début à la fin.

## Ce que le staff regarde
- **La cohérence** avec ton personnage : son clan, son village, son grade.
- **La progression** : on ne maîtrise pas une technique en une seule séance.
- **Les preuves** : des captures lisibles, où l''on reconnaît la scène.
- **La longueur** : chaque catégorie a un minimum, mais un bon récit dit surtout où, quand, avec qui et ce que ton personnage en retire.

## Ce qui mène à un refus
- Un récit copié, ou sans rapport avec ce qui s''est passé en jeu.
- Des captures modifiées ou reprises d''un autre joueur.
- Une technique ou un pouvoir que ton grade ou ton clan ne permet pas.

## Après la relecture
- **À corriger** : lis la note du staff, corrige et renvoie. Le suivi repart en relecture.
- **Refusé** : tu peux demander des explications dans la discussion du suivi, en restant correct.
- **Validé** : le résultat compte pour ton personnage (grade, technique, objet).

## Exemple de bon suivi
[exemple]
**Entraînement · Contrôle du sable de fer**
10ᵉ jour de Shimotsuki, an 5 de l''ère Sandaime, heure du Tigre.
Sora Jishaku quitte Suna avant l''aube et rejoint les rochers rouges, à une heure de marche à l''est du village. Il pose trois kunai sur une pierre plate et s''assoit en tailleur.
> Si je n''arrive pas à les soulever tous les trois, mon sensei me renverra aux exercices de base.
Il concentre son chakra dans ses paumes. Le premier kunai tremble, glisse, puis retombe. Il recommence pendant près de deux heures. À la fin de la matinée, il arrive à en faire léviter deux à hauteur de genou, quelques secondes, avant que sa tête se mette à tourner.
- Pas encore… mais c''est mieux qu''hier, souffle-t-il en ramassant ses armes.
Il rentre au village épuisé et note dans son carnet : deux kunai, dix secondes. Le troisième reste à travailler.
[/exemple]
Ce récit dit où et quand, montre l''effort et une vraie limite (le troisième kunai), et laisse de la place pour un prochain suivi.')
on conflict (code) do nothing;

create or replace function public.avant_page() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  new.code := old.code;
  new.modifie_le := now();
  new.modifie_par := auth.uid();
  perform public.noter('page_modifiee', 'Règlement des suivis', '');
  return new;
end $$;
drop trigger if exists page_modif on public.pages;
create trigger page_modif before update on public.pages
  for each row execute function public.avant_page();

-- Suppression de compte par le joueur lui-même (droit à l'effacement)
-- 1. demander_suppression() ouvre une fenêtre d'une heure ;
-- 2. le site efface les captures du joueur (seulement pendant cette fenêtre) ;
-- 3. supprimer_mon_compte() efface les dossiers, suivis, messages, le profil et le compte.
alter table public.profils add column if not exists suppression_le timestamptz;

create or replace function public.demander_suppression() returns void
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then raise exception 'Connecte-toi d''abord.'; end if;
  if exists (select 1 from public.profils where id = auth.uid() and est_fondateur) then
    raise exception 'Le fondateur ne peut pas supprimer son compte depuis le site.';
  end if;
  update public.profils set suppression_le = now() where id = auth.uid();
end $$;

create or replace function public.suppression_ouverte() returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.profils
                 where id = auth.uid() and suppression_le > now() - interval '1 hour');
$$;

create or replace function public.supprimer_mon_compte() returns void
language plpgsql security definer set search_path = public as $$
declare
  v uuid := auth.uid();
begin
  if v is null then raise exception 'Connecte-toi d''abord.'; end if;
  if exists (select 1 from public.profils where id = v and est_fondateur) then
    raise exception 'Le fondateur ne peut pas supprimer son compte depuis le site.';
  end if;
  if not public.suppression_ouverte() then
    raise exception 'La demande de suppression a expiré. Recommence.';
  end if;
  perform public.noter('compte_supprime', 'Un joueur a supprimé son compte', '');
  -- les anciennes lignes du journal qui le nomment deviennent anonymes
  update public.journal set cible = 'Compte supprimé'
   where cible = (select pseudo from public.profils where id = v)
      or cible in (select btrim(prenom || ' ' || clan) from public.personnages where joueur_id = v);
  -- à partir d'ici, rien de nominatif n'est écrit dans le journal
  perform set_config('suivis.suppression', '1', true);
  delete from public.personnages where joueur_id = v;
  delete from public.profils where id = v;
  delete from auth.users where id = v;
end $$;

-- ---------------------------------------------------------------------
-- ---------------------------------------------------------------------
-- Suivis à plusieurs : le staff rattache un suivi au dossier d'autres
-- joueurs présents dans la scène. Le suivi apparaît dans leur dossier
-- (lecture seule ; la discussion reste entre l'auteur et le staff).
-- ---------------------------------------------------------------------
create table if not exists public.suivi_participants (
  suivi_id      uuid not null references public.suivis(id) on delete cascade,
  personnage_id uuid not null references public.personnages(id) on delete cascade,
  ajoute_par    uuid references public.profils(id) on delete set null,
  cree_le       timestamptz not null default now(),
  primary key (suivi_id, personnage_id)
);
create index if not exists suivi_participants_perso on public.suivi_participants (personnage_id);

-- le joueur connecté a-t-il un perso rattaché à ce suivi ?
create or replace function public.participe_au_suivi(p_suivi uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.suivi_participants sp join public.personnages m on m.id = sp.personnage_id
                 where sp.suivi_id = p_suivi and m.joueur_id = auth.uid());
$$;
-- ce perso apparaît-il dans une scène partagée avec un perso du joueur connecté ?
create or replace function public.voit_perso_par_scene(p_perso uuid) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.suivi_participants sp
                   join public.suivis s on s.id = sp.suivi_id
                   join public.personnages m on m.id = sp.personnage_id
                  where m.joueur_id = auth.uid() and s.personnage_id = p_perso);
$$;
-- une capture fait-elle partie d'un suivi partagé avec le joueur connecté ?
create or replace function public.voit_capture_partagee(p_nom text) returns boolean
language sql stable security definer set search_path = public as $$
  select exists (select 1 from public.suivi_participants sp
                   join public.suivis s on s.id = sp.suivi_id
                   join public.personnages m on m.id = sp.personnage_id
                  where m.joueur_id = auth.uid() and p_nom = any (s.images));
$$;

create or replace function public.avant_participant() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if exists (select 1 from public.suivis where id = new.suivi_id and personnage_id = new.personnage_id) then
    raise exception 'Ce personnage est déjà l''auteur de ce suivi.';
  end if;
  new.ajoute_par := auth.uid();
  new.cree_le := now();
  return new;
end $$;
drop trigger if exists participant_avant on public.suivi_participants;
create trigger participant_avant before insert on public.suivi_participants
  for each row execute function public.avant_participant();

-- journal + message Discord au joueur rattaché
create or replace function public.apres_participant() returns trigger
language plpgsql security definer set search_path = public as $$
declare
  per public.personnages%rowtype; s public.suivis%rowtype; j public.profils%rowtype;
  hook text := case when public.secret('discord_webhook_joueurs') like 'https://%' then 'discord_webhook_joueurs' else 'discord_webhook' end;
begin
  if tg_op = 'DELETE' then
    -- suppression d'un compte par son joueur : rien de nominatif dans le journal
    if coalesce(current_setting('suivis.suppression', true), '') = '1' then return old; end if;
    select * into per from public.personnages where id = old.personnage_id;
    select * into s from public.suivis where id = old.suivi_id;
    if per.id is not null and s.id is not null then
      perform public.noter('participant_retire', btrim(per.prenom || ' ' || per.clan), s.titre);
    end if;
    return old;
  end if;
  select * into per from public.personnages where id = new.personnage_id;
  select * into s from public.suivis where id = new.suivi_id;
  perform public.noter('participant_ajoute', btrim(per.prenom || ' ' || per.clan), s.titre);
  select * into j from public.profils where id = per.joueur_id;
  if j.discord_id is not null then
    perform public.envoyer_discord(hook, jsonb_strip_nulls(jsonb_build_object(
      'content', '<@' || j.discord_id || '>',
      'allowed_mentions', jsonb_build_object('users', jsonb_build_array(j.discord_id)),
      'embeds', jsonb_build_array(jsonb_build_object('title', left('Scène partagée : ' || s.titre, 250),
        'description', 'Le staff a rattaché ce suivi au dossier de ' || btrim(per.prenom || ' ' || per.clan) || '.',
        'url', public.lien_suivi(s.id), 'color', 9853672, 'footer', jsonb_build_object('text', 'Suivis RP · Atome RP'))))));
  end if;
  return new;
end $$;
drop trigger if exists participant_apres on public.suivi_participants;
create trigger participant_apres after insert or delete on public.suivi_participants
  for each row when (auth.uid() is not null) execute function public.apres_participant();

-- ---------------------------------------------------------------------
-- Avertissements : notés par le staff sur un joueur (visibles du staff seulement)
-- ---------------------------------------------------------------------
create table if not exists public.avertissements (
  id        bigint generated always as identity primary key,
  joueur_id uuid not null references public.profils(id) on delete cascade,
  motif     text not null check (char_length(btrim(motif)) between 3 and 500),
  gravite   text not null default 'leger' check (gravite in ('leger', 'grave')),
  par       uuid references public.profils(id) on delete set null,
  cree_le   timestamptz not null default now()
);
create index if not exists avertissements_joueur on public.avertissements (joueur_id, cree_le desc);
create or replace function public.avant_avertissement() returns trigger
language plpgsql security definer set search_path = public as $$
begin
  if tg_op = 'INSERT' then
    new.par := auth.uid(); new.cree_le := now();
    perform public.noter('avertissement', coalesce((select pseudo from public.profils where id = new.joueur_id), '?'), case new.gravite when 'grave' then 'grave' else 'léger' end);
    return new;
  end if;
  if coalesce(current_setting('suivis.suppression', true), '') <> '1' then
    perform public.noter('avertissement_retire', coalesce((select pseudo from public.profils where id = old.joueur_id), '?'), '');
  end if;
  return old;
end $$;
drop trigger if exists avertissement_avant on public.avertissements;
create trigger avertissement_avant before insert or delete on public.avertissements
  for each row when (auth.uid() is not null) execute function public.avant_avertissement();

-- 7. RÈGLES DE SÉCURITÉ (qui voit et modifie quoi)
-- ---------------------------------------------------------------------
alter table public.profils     enable row level security;
alter table public.personnages enable row level security;
alter table public.suivis      enable row level security;
alter table public.messages    enable row level security;
alter table public.decisions   enable row level security;
alter table public.notes_staff enable row level security;
alter table public.categories  enable row level security;
alter table public.clans       enable row level security;
alter table public.journal     enable row level security;
alter table public.modeles     enable row level security;
alter table public.historique_grades enable row level security;

drop policy if exists journal_lecture on public.journal;
create policy journal_lecture on public.journal for select to authenticated using (public.est_admin());
drop policy if exists modele_lecture on public.modeles;
create policy modele_lecture on public.modeles for select to authenticated using (public.est_staff());
drop policy if exists modele_ajout on public.modeles;
create policy modele_ajout on public.modeles for insert to authenticated with check (public.est_admin());
drop policy if exists modele_modif on public.modeles;
create policy modele_modif on public.modeles for update to authenticated using (public.est_admin()) with check (public.est_admin());
drop policy if exists modele_suppression on public.modeles;
create policy modele_suppression on public.modeles for delete to authenticated using (public.est_admin());

alter table public.suivi_participants enable row level security;
drop policy if exists participant_lecture on public.suivi_participants;
create policy participant_lecture on public.suivi_participants for select to authenticated
  using (public.est_staff()
         or exists (select 1 from public.personnages p where p.id = personnage_id and p.joueur_id = auth.uid())
         or exists (select 1 from public.suivis s join public.personnages p on p.id = s.personnage_id where s.id = suivi_id and p.joueur_id = auth.uid()));
drop policy if exists participant_ajout on public.suivi_participants;
create policy participant_ajout on public.suivi_participants for insert to authenticated with check (public.est_staff());
drop policy if exists participant_retrait on public.suivi_participants;
create policy participant_retrait on public.suivi_participants for delete to authenticated using (public.est_staff());

alter table public.avertissements enable row level security;
drop policy if exists avertissement_lecture on public.avertissements;
create policy avertissement_lecture on public.avertissements for select to authenticated using (public.est_staff());
drop policy if exists avertissement_ajout on public.avertissements;
create policy avertissement_ajout on public.avertissements for insert to authenticated with check (public.est_staff() and joueur_id <> auth.uid());
drop policy if exists avertissement_retrait on public.avertissements;
create policy avertissement_retrait on public.avertissements for delete to authenticated using (public.est_admin() or par = auth.uid());

alter table public.parametres enable row level security;
drop policy if exists parametre_lecture on public.parametres;
create policy parametre_lecture on public.parametres for select to anon, authenticated using (true);
drop policy if exists parametre_modif on public.parametres;
create policy parametre_modif on public.parametres for update to authenticated using (public.est_admin()) with check (public.est_admin());

alter table public.pages enable row level security;
drop policy if exists page_lecture on public.pages;
create policy page_lecture on public.pages for select to anon, authenticated using (true);
drop policy if exists page_modif on public.pages;
create policy page_modif on public.pages for update to authenticated using (public.est_admin()) with check (public.est_admin());
drop policy if exists grades_lecture on public.historique_grades;
create policy grades_lecture on public.historique_grades for select to authenticated
  using (public.est_staff() or exists (select 1 from public.personnages p where p.id = personnage_id and p.joueur_id = auth.uid()));

drop policy if exists categorie_lecture on public.categories;
create policy categorie_lecture on public.categories for select to authenticated using (true);
drop policy if exists categorie_ajout on public.categories;
create policy categorie_ajout on public.categories for insert to authenticated with check (public.est_admin());
drop policy if exists categorie_modif on public.categories;
create policy categorie_modif on public.categories for update to authenticated using (public.est_admin()) with check (public.est_admin());
drop policy if exists clan_lecture on public.clans;
create policy clan_lecture on public.clans for select to authenticated using (true);
drop policy if exists clan_ajout on public.clans;
create policy clan_ajout on public.clans for insert to authenticated with check (public.est_admin());
drop policy if exists clan_modif on public.clans;
create policy clan_modif on public.clans for update to authenticated using (public.est_admin()) with check (public.est_admin());

-- Profils : on voit le sien, ceux du staff ; le staff voit tout le monde
drop policy if exists profils_lecture on public.profils;
create policy profils_lecture on public.profils for select to authenticated
  using (id = auth.uid() or est_staff or est_admin or est_fondateur or public.est_staff());

-- Personnages : le joueur voit et gère les siens, le staff voit tout
drop policy if exists perso_lecture on public.personnages;
create policy perso_lecture on public.personnages for select to authenticated
  using (joueur_id = auth.uid() or public.est_staff() or public.voit_perso_par_scene(id));
drop policy if exists perso_creation on public.personnages;
create policy perso_creation on public.personnages for insert to authenticated
  with check (joueur_id = auth.uid() and public.est_accepte()
    and (portrait = '' or split_part(portrait, '/', 1) = auth.uid()::text));
drop policy if exists perso_modif on public.personnages;
create policy perso_modif on public.personnages for update to authenticated
  using (public.est_staff() or (joueur_id = auth.uid() and public.est_accepte()))
  with check (public.est_staff() or (joueur_id = auth.uid() and public.est_accepte()));
drop policy if exists perso_suppression on public.personnages;
create policy perso_suppression on public.personnages for delete to authenticated
  using (public.est_admin());

-- Suivis
drop policy if exists suivi_lecture on public.suivis;
create policy suivi_lecture on public.suivis for select to authenticated
  using (public.est_staff() or public.participe_au_suivi(id) or exists (
    select 1 from public.personnages p where p.id = personnage_id and p.joueur_id = auth.uid()));
drop policy if exists suivi_creation on public.suivis;
create policy suivi_creation on public.suivis for insert to authenticated
  with check (auteur_id = auth.uid() and statut = 'en_attente' and traite_par is null and exists (
    select 1 from public.personnages p where p.id = personnage_id and p.joueur_id = auth.uid() and p.etat = 'actif')
    and exists (select 1 from public.categories c where c.code = genre and c.actif)
    and public.est_accepte());
-- Le joueur ne modifie que s'il attend ou doit corriger ; modifier = renvoyer en relecture
drop policy if exists suivi_modif on public.suivis;
create policy suivi_modif on public.suivis for update to authenticated
  using (public.est_staff() or (auteur_id = auth.uid() and statut in ('en_attente', 'a_corriger') and public.est_accepte()))
  with check (public.est_staff() or (auteur_id = auth.uid() and statut = 'en_attente' and public.est_accepte()));
drop policy if exists suivi_suppression on public.suivis;
create policy suivi_suppression on public.suivis for delete to authenticated
  using (public.est_admin() or (auteur_id = auth.uid() and statut = 'en_attente'));

-- Messages : lisibles par le joueur du dossier et le staff ; jamais modifiés
drop policy if exists message_lecture on public.messages;
create policy message_lecture on public.messages for select to authenticated
  using (public.est_staff() or exists (
    select 1 from public.suivis s join public.personnages p on p.id = s.personnage_id
     where s.id = suivi_id and p.joueur_id = auth.uid()));
drop policy if exists message_envoi on public.messages;
create policy message_envoi on public.messages for insert to authenticated
  with check (
    auteur_id = auth.uid()
    and (genre = 'message' or (genre = 'correction' and public.est_staff()))
    and (public.est_staff() or (public.est_accepte() and exists (
      select 1 from public.suivis s join public.personnages p on p.id = s.personnage_id
       where s.id = suivi_id and p.joueur_id = auth.uid()))));

-- Décisions : chaque staff voit les siennes, les admins voient tout (écrites seulement par la base)
drop policy if exists decision_lecture on public.decisions;
create policy decision_lecture on public.decisions for select to authenticated
  using (staff_id = auth.uid() or public.est_admin());

-- Notes privées : écrites par les admins, lues par le staff concerné et les admins, jamais par les joueurs
drop policy if exists note_lecture on public.notes_staff;
create policy note_lecture on public.notes_staff for select to authenticated
  using (staff_id = auth.uid() or public.est_admin());
drop policy if exists note_envoi on public.notes_staff;
create policy note_envoi on public.notes_staff for insert to authenticated
  with check (public.est_admin() and auteur_id = auth.uid() and exists (
    select 1 from public.profils p where p.id = staff_id and (p.est_staff or p.est_admin or p.est_fondateur)));

-- Droits de base
revoke all on public.profils, public.personnages, public.suivis, public.messages from anon;
grant select on public.profils to authenticated;
grant select, insert, update, delete on public.personnages, public.suivis to authenticated;
grant select, insert on public.messages to authenticated;
grant usage on sequence public.messages_id_seq to authenticated;
revoke all on public.decisions, public.notes_staff, public.categories, public.clans from anon;
grant select, insert, update on public.categories, public.clans to authenticated;
revoke all on public.journal, public.modeles, public.historique_grades from anon;
grant select on public.journal, public.historique_grades to authenticated;
grant select, insert, update, delete on public.modeles to authenticated;
grant usage on sequence public.modeles_id_seq to authenticated;
grant select on public.pages to anon, authenticated;
grant select on public.parametres to anon, authenticated;
grant select, insert, delete on public.suivi_participants to authenticated;
grant select, insert, delete on public.avertissements to authenticated;
grant usage on sequence public.avertissements_id_seq to authenticated;
revoke execute on function public.participe_au_suivi(uuid) from public, anon;
revoke execute on function public.voit_perso_par_scene(uuid) from public, anon;
revoke execute on function public.voit_capture_partagee(text) from public, anon;
grant execute on function public.participe_au_suivi(uuid), public.voit_perso_par_scene(uuid), public.voit_capture_partagee(text) to authenticated;
grant update (valeur) on public.parametres to authenticated;
revoke execute on function public.renommer(text, text, text) from public, anon;
grant execute on function public.renommer(text, text, text) to authenticated;
grant update (contenu) on public.pages to authenticated;
revoke execute on function public.demander_suppression() from public, anon;
revoke execute on function public.supprimer_mon_compte() from public, anon;
grant execute on function public.demander_suppression(), public.supprimer_mon_compte(), public.suppression_ouverte() to authenticated;
grant select on public.decisions to authenticated;
-- les petites fonctions utilisées par les règles de sécurité : accès donné explicitement
-- (le site marche ainsi même si l'option « Grant API access to new tables automatically » est décochée)
grant usage on schema public to anon, authenticated;
grant execute on function public.est_staff(), public.est_admin(), public.est_fondateur(), public.est_accepte(),
  public.villages_valides(), public.grades_valides(boolean) to authenticated;
grant select, insert on public.notes_staff to authenticated;
grant usage on sequence public.notes_staff_id_seq to authenticated;

revoke execute on function public.traiter_suivi(uuid, text, text) from public, anon;
revoke execute on function public.definir_staff(uuid, boolean) from public, anon;
revoke execute on function public.definir_admin(uuid, boolean) from public, anon;
grant execute on function public.definir_admin(uuid, boolean) to authenticated;
grant execute on function public.est_fondateur() to authenticated;
grant execute on function public.est_accepte() to authenticated;
revoke execute on function public.definir_acces(uuid, text) from public, anon;
grant execute on function public.definir_acces(uuid, text) to authenticated;
revoke execute on function public.prendre_suivi(uuid, boolean) from public, anon;
grant execute on function public.prendre_suivi(uuid, boolean) to authenticated;
revoke execute on function public.noms_personnages() from public, anon;
grant execute on function public.noms_personnages() to authenticated;
grant execute on function public.traiter_suivi(uuid, text, text) to authenticated;
grant execute on function public.definir_staff(uuid, boolean) to authenticated;
grant execute on function public.est_staff() to authenticated;
grant execute on function public.est_admin() to authenticated;

-- ---------------------------------------------------------------------
-- 8. CAPTURES D'ÉCRAN (dossier privé « preuves », 5 Mo max par image)
-- ---------------------------------------------------------------------
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('preuves', 'preuves', false, 5242880, array['image/png', 'image/jpeg', 'image/webp', 'image/gif'])
on conflict (id) do update
  set public = false, file_size_limit = 5242880,
      allowed_mime_types = array['image/png', 'image/jpeg', 'image/webp', 'image/gif'];

-- Dossier public « site » : l'image de fond de l'accueil, envoyée depuis Réglages (lecture par tous, écriture par les admins)
insert into storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
values ('site', 'site', true, 5242880, array['image/jpeg', 'image/webp', 'image/png'])
on conflict (id) do update
  set public = true, file_size_limit = 5242880, allowed_mime_types = array['image/jpeg', 'image/webp', 'image/png'];
drop policy if exists site_ajout on storage.objects;
create policy site_ajout on storage.objects for insert to authenticated
  with check (bucket_id = 'site' and public.est_admin());
drop policy if exists site_lecture_admin on storage.objects;
create policy site_lecture_admin on storage.objects for select to authenticated
  using (bucket_id = 'site' and public.est_admin());
drop policy if exists site_suppression on storage.objects;
create policy site_suppression on storage.objects for delete to authenticated
  using (bucket_id = 'site' and public.est_admin());

drop policy if exists preuves_envoi on storage.objects;
create policy preuves_envoi on storage.objects for insert to authenticated
  with check (bucket_id = 'preuves' and (storage.foldername(name))[1] = auth.uid()::text and public.est_accepte());
drop policy if exists preuves_lecture on storage.objects;
create policy preuves_lecture on storage.objects for select to authenticated
  using (bucket_id = 'preuves' and ((storage.foldername(name))[1] = auth.uid()::text or public.est_staff() or public.voit_capture_partagee(name)));
-- Un joueur ne peut effacer ses captures que pendant la suppression de son compte (sinon il pourrait retirer ses preuves)
-- Un admin efface les captures d'un dossier qu'il supprime
drop policy if exists preuves_suppression_admin on storage.objects;
create policy preuves_suppression_admin on storage.objects for delete to authenticated
  using (bucket_id = 'preuves' and public.est_admin());
drop policy if exists preuves_suppression on storage.objects;
create policy preuves_suppression on storage.objects for delete to authenticated
  using (bucket_id = 'preuves' and (storage.foldername(name))[1] = auth.uid()::text and public.suppression_ouverte());

-- ---------------------------------------------------------------------
-- 9. TEMPS RÉEL (les messages apparaissent sans recharger)
-- ---------------------------------------------------------------------
do $$
begin
  begin
    alter publication supabase_realtime add table public.messages;
  exception when duplicate_object then null;
  end;
  begin
    alter publication supabase_realtime add table public.suivis;
  exception when duplicate_object then null;
  end;
end $$;

-- Fin. Étapes suivantes : voir le GUIDE (webhook Discord, devenir admin).
