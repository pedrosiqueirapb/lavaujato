-- 04 - Storage: bucket publico de imagens com limites garantidos e sem escrita/listagem anonima.
begin;
create extension if not exists pgtap with schema extensions;

select plan(8);

select ok(exists (select 1 from storage.buckets where id = 'site-images'), 'bucket site-images existe');

select is(
  (select public from storage.buckets where id = 'site-images'),
  true,
  'bucket site-images e publico (leitura por URL publica, usada pelo site)'
);

select is(
  (select file_size_limit from storage.buckets where id = 'site-images'),
  5242880::bigint,
  'limite de 5 MB aplicado'
);

select ok(
  (select allowed_mime_types @> array['image/jpeg','image/png','image/webp']
      and allowed_mime_types <@ array['image/jpeg','image/png','image/webp']
     from storage.buckets where id = 'site-images'),
  'somente jpeg, png e webp permitidos'
);

select ok(
  (select relrowsecurity from pg_class where oid = 'storage.objects'::regclass),
  'RLS ligado em storage.objects'
);

select is(
  (select count(*)::int
     from pg_policies
    where schemaname = 'storage'
      and tablename = 'objects'
      and roles && array['anon', 'authenticated', 'public']::name[]),
  0,
  'nenhuma policy em storage.objects para anon/authenticated/public (escrita, listagem e remocao so pelo backend)'
);

set local role anon;
select throws_ok(
  $$insert into storage.objects (bucket_id, name) values ('site-images', 'zz/anon-upload.webp')$$,
  '42501', null,
  'anon nao consegue enviar arquivos'
);
reset role;

set local role authenticated;
select throws_ok(
  $$insert into storage.objects (bucket_id, name) values ('site-images', 'zz/auth-upload.webp')$$,
  '42501', null,
  'authenticated nao consegue enviar arquivos'
);
reset role;

select * from finish();
rollback;
