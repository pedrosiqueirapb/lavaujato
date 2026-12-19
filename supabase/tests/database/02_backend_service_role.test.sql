-- 02 - O backend (service_role) continua funcionando: operacoes autorizadas passam e as
-- restricoes de integridade de payment_links valem. Dados ficticios, tudo revertido no rollback.
begin;
create extension if not exists pgtap with schema extensions;

select plan(8);

set local role service_role;

select lives_ok(
  $$insert into public.services (title, description) values ('ZZ servico teste', 'ficticio')$$,
  'service_role insere em tabela de conteudo publico'
);

select is(
  (select count(*)::int from public.services where title = 'ZZ servico teste'),
  1,
  'service_role le o que inseriu (RLS nao bloqueia o backend)'
);

select lives_ok(
  $$insert into public.clients (id, name, phone, address)
    values ('00000000-0000-0000-0000-0000000000a1', 'enc-nome', 'enc-fone', 'enc-end')$$,
  'service_role insere em tabela administrativa (clients)'
);

select is(
  (select count(*)::int from public.clients where id = '00000000-0000-0000-0000-0000000000a1'),
  1,
  'service_role le clients'
);

select lives_ok(
  $$insert into public.payment_links
      (slug, asaas_customer_id, customer_name, item_type, item_name, value, charge_type, payment_method, installment_count)
    values ('zz-slug-teste', 'cus_000', 'Cliente Ficticio', 'service', 'Banho', 49.90, 'SINGLE', 'CREDIT_CARD', 3)$$,
  'service_role cria link de pagamento valido'
);

select throws_ok(
  $$insert into public.payment_links
      (slug, asaas_customer_id, customer_name, item_type, item_name, value, charge_type, payment_method)
    values ('zz-slug-valor-zero', 'cus_000', 'Cliente Ficticio', 'service', 'Banho', 0, 'SINGLE', 'PIX')$$,
  '23514', null,
  'constraint rejeita valor <= 0 em novas linhas'
);

select throws_ok(
  $$insert into public.payment_links
      (slug, asaas_customer_id, customer_name, item_type, item_name, value, charge_type, payment_method, installment_count)
    values ('zz-slug-parcelas', 'cus_000', 'Cliente Ficticio', 'service', 'Banho', 10, 'SINGLE', 'CREDIT_CARD', 7)$$,
  '23514', null,
  'constraint rejeita parcelas fora de 1 a 6 em novas linhas'
);

select lives_ok(
  $$delete from public.services where title = 'ZZ servico teste'$$,
  'service_role apaga o que criou'
);

reset role;

select * from finish();
rollback;
