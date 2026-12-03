-- Execute somente no Supabase gratuito dedicado ao laboratório.
begin;

create role auth_lab_runner nologin nosuperuser nocreatedb nocreaterole noinherit noreplication nobypassrls;
create schema auth_lab;
revoke all on schema auth_lab from public, anon, authenticated, service_role;
grant usage on schema auth_lab to auth_lab_runner;

create table auth_lab.identidade (marcador text primary key);
insert into auth_lab.identidade values ('laboratorio-publico-auth-v1');
alter table auth_lab.identidade enable row level security;
create policy leitura_marcador on auth_lab.identidade for select to auth_lab_runner using (true);
revoke all on auth_lab.identidade from public, anon, authenticated, service_role;
grant select on auth_lab.identidade to auth_lab_runner;

create table auth_lab.sessions (
    id text primary key check (id ~ '^[0-9a-f]{64}$'),
    expira bigint not null,
    token_expira bigint not null,
    tokens text not null
);
create index sessions_expira on auth_lab.sessions (expira);
alter table auth_lab.sessions enable row level security;
create policy sessao_laboratorio on auth_lab.sessions for all to auth_lab_runner using (true) with check (true);
revoke all on auth_lab.sessions from public, anon, authenticated, service_role;
grant select, insert, update, delete on auth_lab.sessions to auth_lab_runner;

commit;
