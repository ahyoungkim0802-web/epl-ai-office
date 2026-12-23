-- =============================================================================
-- EPL 무료 전자동의서 (멀티 학원 · SaaS형) — Supabase SQL
-- 프로젝트: ugqrhtacswlchatlbxpc (MONSTER WORLD 프로젝트에 새 테이블만 추가)
-- 실행: Supabase 대시보드 → SQL Editor → New query → 전체 붙여넣고 Run
-- 여러 번 실행해도 안전합니다. 기존 MONSTER WORLD 테이블(mw_*)은 건드리지 않습니다.
--
-- * 기존 EPL 영어학원 전용 동의서(epl-concent / Google Form / Apps Script)와
--   데이터·설정을 섞지 않는 완전히 독립된 테이블/함수(cf_*)입니다.
-- * 테이블은 RLS + 권한 회수로 직접 접근을 막고, SECURITY DEFINER 함수(cf_*)로만
--   학원 코드 + 관리자 비밀번호(세션 토큰) 인증을 거쳐 읽고 씁니다.
-- * 슈퍼관리자(본사) 키: 아래 <OWNER_KEY> 자리에 실제 키를 넣어 실행합니다.
--   이 파일(공개 저장소)에는 실제 키를 적지 않습니다.
-- =============================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------------------------------------------------------------------------
-- 1) 테이블
-- ---------------------------------------------------------------------------
create table if not exists public.consent_academies (
  code        text primary key check (code ~ '^[a-z0-9]{3,20}$'),
  name        text not null,
  director    text not null,
  phone       text not null,
  email       text default '',
  pw_hash     text not null,
  retention   text not null default '퇴원 후 1년',
  notice      text not null default '',
  badge       text not null default '2026 신규생 등록',
  clauses     jsonb not null default '[]'::jsonb,
  quota       int not null default 10 check (quota >= 0),   -- 사용 가능한 총 건수(무료 10건 + 충전 건수)
  is_unlimited boolean not null default false,            -- true면 건수 제한 없음(EPL 본사·테스트 학원)
  created_at  timestamptz not null default now(),
  updated_at  timestamptz not null default now()
);

-- 가입 폼에서 이메일 입력은 제거됨(값은 항상 ''). 기존 설치에도 idempotent하게 적용.
alter table public.consent_academies alter column email drop not null;
alter table public.consent_academies alter column email set default '';

-- 최초 10건 무료 + 11건째부터 건당 200원(충전제). 기존 설치에도 idempotent하게 적용.
alter table public.consent_academies add column if not exists quota int not null default 10;
alter table public.consent_academies add column if not exists is_unlimited boolean not null default false;

-- EPL 본사(자사) 학원은 무제한.
update public.consent_academies set is_unlimited = true where code = 'epl' and is_unlimited = false;

create table if not exists public.consent_submissions (
  id            uuid primary key default gen_random_uuid(),
  academy_code  text not null references public.consent_academies(code) on delete cascade,
  doc_no        text not null,
  submitted_at  timestamptz not null default now(),
  student_name  text not null,
  birth_raw     text,
  birth_label   text,
  gender        text,
  address       text,
  parent_name   text,
  parent_phone  text,
  allergy       text,
  emergency     text,
  cash_receipt  text,
  agreements    jsonb not null default '[]'::jsonb,
  rules_agree   boolean not null default false,
  rules_agree_label text,
  portrait      text,
  signature     text,
  meta          jsonb not null default '{}'::jsonb
);

create index if not exists consent_submissions_code_time_idx
  on public.consent_submissions (academy_code, submitted_at desc);

create table if not exists public.consent_admin_sessions (
  token         text primary key,
  academy_code  text not null references public.consent_academies(code) on delete cascade,
  created_at    timestamptz not null default now(),
  expires_at    timestamptz not null
);

create index if not exists consent_admin_sessions_code_idx
  on public.consent_admin_sessions (academy_code);

create table if not exists public.consent_owner_config (
  k text primary key,
  v text not null
);

-- ---------------------------------------------------------------------------
-- 2) 테이블 직접 접근 차단 (RLS + 권한 회수) — 함수로만 접근
-- ---------------------------------------------------------------------------
alter table public.consent_academies       enable row level security;
alter table public.consent_submissions     enable row level security;
alter table public.consent_admin_sessions  enable row level security;
alter table public.consent_owner_config    enable row level security;

revoke all on public.consent_academies      from anon, authenticated;
revoke all on public.consent_submissions    from anon, authenticated;
revoke all on public.consent_admin_sessions from anon, authenticated;
revoke all on public.consent_owner_config   from anon, authenticated;

-- ---------------------------------------------------------------------------
-- 3) 내부 도우미
-- ---------------------------------------------------------------------------
create or replace function public.cf__academy_json(a public.consent_academies)
returns jsonb
language sql
stable
security definer
set search_path = public, extensions
as $$
  select jsonb_build_object(
    'code', a.code,
    'name', a.name,
    'director', a.director,
    'phone', a.phone,
    'email', coalesce(a.email, ''),
    'retention', a.retention,
    'notice', a.notice,
    'badge', a.badge,
    'clauses', a.clauses,
    'quota', a.quota,
    'is_unlimited', a.is_unlimited,
    'used', (select count(*)::int from public.consent_submissions s where s.academy_code = a.code),
    'created_at', a.created_at,
    'updated_at', a.updated_at
  );
$$;

create or replace function public.cf__need_session(p_code text, p_token text)
returns public.consent_academies
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  a public.consent_academies;
  v_code text := lower(btrim(coalesce(p_code, '')));
begin
  if coalesce(btrim(p_token), '') = '' then
    raise exception '관리자 로그인이 필요합니다.';
  end if;
  select s.academy_code into v_code
    from public.consent_admin_sessions s
   where s.token = p_token
     and s.academy_code = v_code
     and s.expires_at > now();
  if not found then
    raise exception '로그인이 만료되었습니다. 다시 로그인해 주세요.';
  end if;
  select * into a from public.consent_academies where code = v_code;
  if not found then
    raise exception '학원을 찾을 수 없습니다.';
  end if;
  return a;
end;
$$;

revoke all on function public.cf__academy_json(public.consent_academies) from public, anon, authenticated;
revoke all on function public.cf__need_session(text, text) from public, anon, authenticated;

-- ---------------------------------------------------------------------------
-- 4) 원장님 가입 · 로그인 · 세션
-- ---------------------------------------------------------------------------
-- p_email 은 입력란 제거로 항상 '' (기본값) — 이메일 형식 검사 없음.
create or replace function public.cf_signup(
  p_name text,
  p_director text,
  p_phone text,
  p_email text default '',
  p_password text default '',
  p_code text default null,
  p_retention text default null
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_name     text := btrim(coalesce(p_name, ''));
  v_director text := btrim(coalesce(p_director, ''));
  v_phone    text := btrim(coalesce(p_phone, ''));
  v_email    text := lower(btrim(coalesce(p_email, '')));
  v_code     text := lower(btrim(coalesce(p_code, '')));
  v_ret      text := btrim(coalesce(p_retention, ''));
  v_a        public.consent_academies;
  v_try      int := 0;
begin
  if v_name = '' then raise exception '학원명을 입력해 주세요.'; end if;
  if length(v_name) > 60 then raise exception '학원명은 60자 이내로 입력해 주세요.'; end if;
  if v_director = '' then raise exception '원장님 성함을 입력해 주세요.'; end if;
  if length(regexp_replace(v_phone, '[^0-9]', '', 'g')) < 9 then
    raise exception '연락처를 정확히 입력해 주세요. (예: 010-1234-5678)';
  end if;
  if length(coalesce(p_password, '')) < 4 then
    raise exception '비밀번호는 4자리 이상으로 정해 주세요.';
  end if;
  if length(coalesce(p_password, '')) > 100 then
    raise exception '비밀번호는 100자 이하로 정해 주세요.';
  end if;
  if v_ret = '' then v_ret := '퇴원 후 1년'; end if;
  if length(v_ret) > 80 then raise exception '개인정보 보유기간은 80자 이내로 입력해 주세요.'; end if;

  if v_code = '' then
    loop
      v_try := v_try + 1;
      v_code := 'acad' || substr(md5(random()::text || clock_timestamp()::text), 1, 4);
      exit when not exists (select 1 from public.consent_academies where code = v_code);
      if v_try >= 30 then
        raise exception '학원 코드를 자동으로 만들지 못했습니다. 직접 입력해 주세요.';
      end if;
    end loop;
  else
    if v_code !~ '^[a-z0-9]{3,20}$' then
      raise exception '학원 코드는 영문 소문자와 숫자 3~20자로 만들어 주세요. (예: epl01)';
    end if;
    if exists (select 1 from public.consent_academies where code = v_code) then
      raise exception '이미 사용 중인 학원 코드입니다. 다른 코드를 입력해 주세요.';
    end if;
  end if;

  insert into public.consent_academies (code, name, director, phone, email, pw_hash, retention)
  values (v_code, v_name, v_director, v_phone, v_email,
          crypt(p_password, gen_salt('bf', 10)), v_ret)
  returning * into v_a;

  return jsonb_build_object('ok', true, 'academy', public.cf__academy_json(v_a));
end;
$$;

create or replace function public.cf_login(p_code text, p_password text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  a public.consent_academies;
  v_token text;
begin
  select * into a from public.consent_academies where code = lower(btrim(coalesce(p_code, '')));
  if not found then
    raise exception '학원 코드 또는 비밀번호가 맞지 않습니다.';
  end if;
  if a.pw_hash is null or crypt(coalesce(p_password, ''), a.pw_hash) <> a.pw_hash then
    raise exception '학원 코드 또는 비밀번호가 맞지 않습니다.';
  end if;

  delete from public.consent_admin_sessions where expires_at < now();
  v_token := replace(gen_random_uuid()::text, '-', '') || replace(gen_random_uuid()::text, '-', '');
  insert into public.consent_admin_sessions (token, academy_code, expires_at)
  values (v_token, a.code, now() + interval '30 days');

  return jsonb_build_object('ok', true, 'token', v_token, 'academy', public.cf__academy_json(a));
end;
$$;

create or replace function public.cf_me(p_code text, p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  a public.consent_academies;
begin
  a := public.cf__need_session(p_code, p_token);
  return jsonb_build_object('ok', true, 'academy', public.cf__academy_json(a));
exception when others then
  return null;
end;
$$;

create or replace function public.cf_logout(p_code text, p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
begin
  delete from public.consent_admin_sessions
   where token = p_token and academy_code = lower(btrim(coalesce(p_code, '')));
  return jsonb_build_object('ok', true);
end;
$$;

drop function if exists public.cf_save_academy(text, text, text, text, text, text);

create or replace function public.cf_save_academy(
  p_code text,
  p_token text,
  p_name text,
  p_retention text,
  p_notice text,
  p_badge text,
  p_clauses jsonb default null
) returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  a public.consent_academies;
  v_name text := btrim(coalesce(p_name, ''));
  v_ret  text := btrim(coalesce(p_retention, ''));
  v_badge text := btrim(coalesce(p_badge, ''));
begin
  a := public.cf__need_session(p_code, p_token);
  if v_name = '' then raise exception '학원명을 입력해 주세요.'; end if;
  if length(v_name) > 60 then raise exception '학원명은 60자 이내로 입력해 주세요.'; end if;
  if v_ret = '' then v_ret := '퇴원 후 1년'; end if;
  if length(v_ret) > 80 then raise exception '개인정보 보유기간은 80자 이내로 입력해 주세요.'; end if;
  if length(coalesce(p_notice, '')) > 2000 then raise exception '안내 문구는 2000자 이내로 입력해 주세요.'; end if;
  if length(v_badge) > 60 then raise exception '상단 배지는 60자 이내로 입력해 주세요.'; end if;
  if p_clauses is not null then
    if jsonb_typeof(p_clauses) <> 'array' then raise exception '규정 조항 형식이 올바르지 않습니다.'; end if;
    if jsonb_array_length(p_clauses) > 20 then raise exception '규정 조항은 20개까지 저장할 수 있습니다.'; end if;
    if length(p_clauses::text) > 40000 then raise exception '규정 조항 내용이 너무 깁니다.'; end if;
  end if;

  update public.consent_academies
     set name = v_name,
         retention = v_ret,
         notice = coalesce(p_notice, ''),
         badge = coalesce(nullif(v_badge, ''), '2026 신규생 등록'),
         clauses = coalesce(p_clauses, clauses),
         updated_at = now()
   where code = a.code
   returning * into a;

  return jsonb_build_object('ok', true, 'academy', public.cf__academy_json(a));
end;
$$;

-- ---------------------------------------------------------------------------
-- 5) 학부모 화면: 학원 정보 조회 · 동의서 제출
-- ---------------------------------------------------------------------------
create or replace function public.cf_academy(p_code text)
returns jsonb
language sql
stable
security definer
set search_path = public, extensions
as $$
  select jsonb_build_object(
    'code', a.code,
    'name', a.name,
    'retention', a.retention,
    'notice', a.notice,
    'badge', a.badge,
    'clauses', a.clauses,
    'quota', a.quota,
    'is_unlimited', a.is_unlimited,
    'used', (select count(*)::int from public.consent_submissions s where s.academy_code = a.code),
    'remaining', case when a.is_unlimited then null
                      else greatest(a.quota - (select count(*)::int from public.consent_submissions s where s.academy_code = a.code), 0) end
  )
  from public.consent_academies a
  where a.code = lower(btrim(coalesce(p_code, '')));
$$;

create or replace function public.cf_submit(p_code text, p_payload jsonb)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  a public.consent_academies;
  v_payload jsonb := coalesce(p_payload, '{}'::jsonb);
  v_student text := btrim(coalesce(v_payload->>'studentName', ''));
  v_parent  text := btrim(coalesce(v_payload->>'parentName', ''));
  v_sig     text := coalesce(v_payload->>'signature', '');
  v_agreements jsonb := coalesce(v_payload->'agreements', '[]'::jsonb);
  v_id uuid;
  v_doc text;
  v_used int := 0;
  v_now timestamptz := now();
begin
  -- 같은 학원의 동시 제출을 직렬화해 건수 차감(quota 검사)이 정확히 이뤄지게 한다.
  select * into a from public.consent_academies where code = lower(btrim(coalesce(p_code, ''))) for update;
  if not found then raise exception '학원 코드를 확인해 주세요.'; end if;

  if v_student = '' then raise exception '학생 이름을 확인해 주세요.'; end if;
  if v_parent = '' then raise exception '보호자 성함을 확인해 주세요.'; end if;
  if jsonb_typeof(v_agreements) <> 'array' then raise exception '동의 항목 형식이 올바르지 않습니다.'; end if;
  if v_sig not like 'data:image/png;base64,%' then raise exception '서명이 필요합니다.'; end if;
  if length(v_sig) > 1500000 then raise exception '서명 이미지가 너무 큽니다.'; end if;
  if length(v_payload::text) > 1500000 then raise exception '제출 내용이 너무 큽니다.'; end if;

  -- 건수 제한: 무제한 학원이 아니면 지금까지 제출한 수가 quota 이상이면 막는다.
  -- (무료 10건 + 충전 건수 = quota. 제출 1건 = 1건 차감)
  if a.is_unlimited is not true then
    select count(*)::int into v_used from public.consent_submissions where academy_code = a.code;
    if v_used >= a.quota then
      if a.quota <= 10 then
        raise exception '무료 체험 10건이 모두 소진되었습니다.';
      else
        raise exception '사용 가능한 전자동의서 건수가 모두 소진되었습니다. 원장님께 문의해 주세요.';
      end if;
    end if;
  end if;

  v_doc := 'CF-' || upper(a.code) || '-' ||
           to_char(v_now at time zone 'Asia/Seoul', 'YYYYMMDD') || '-' ||
           upper(substr(md5(random()::text || v_now::text), 1, 4));

  insert into public.consent_submissions (
    academy_code, doc_no, submitted_at,
    student_name, birth_raw, birth_label, gender, address,
    parent_name, parent_phone, allergy, emergency, cash_receipt,
    agreements, rules_agree, rules_agree_label, portrait, signature, meta
  ) values (
    a.code, v_doc, v_now,
    left(v_student, 60),
    left(coalesce(v_payload->>'birthRaw', ''), 20),
    left(coalesce(v_payload->>'birthLabel', ''), 40),
    left(coalesce(v_payload->>'gender', ''), 10),
    left(coalesce(v_payload->>'address', ''), 300),
    left(v_parent, 60),
    left(coalesce(v_payload->>'parentPhone', ''), 30),
    left(coalesce(v_payload->>'allergy', ''), 1000),
    left(coalesce(v_payload->>'emergency', ''), 1000),
    left(coalesce(v_payload->>'cashReceipt', ''), 40),
    v_agreements,
    (lower(coalesce(v_payload->>'rulesAgree', 'false')) in ('true', 't', '1', 'yes')),
    left(coalesce(v_payload->>'rulesAgreeLabel', ''), 300),
    left(coalesce(v_payload->>'portrait', ''), 60),
    v_sig,
    jsonb_build_object(
      'titleMain', coalesce(v_payload->>'titleMain', ''),
      'titleSub', coalesce(v_payload->>'titleSub', ''),
      'intro', coalesce(v_payload->>'intro', ''),
      'badge', coalesce(v_payload->>'badge', ''),
      'retention', coalesce(v_payload->>'retention', a.retention),
      'academyName', a.name,
      'portraitTitle', coalesce(v_payload->>'portraitTitle', ''),
      'portraitBody', coalesce(v_payload->>'portraitBody', '')
    )
  ) returning id into v_id;

  return jsonb_build_object('ok', true, 'id', v_id, 'doc_no', v_doc, 'submitted_at', v_now);
end;
$$;

-- ---------------------------------------------------------------------------
-- 6) 원장님 관리자: 제출 내역 (학원별 엄격 격리 · 세션 필수)
-- ---------------------------------------------------------------------------
create or replace function public.cf_admin_list(p_code text, p_token text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  a public.consent_academies;
  v_rows jsonb;
begin
  a := public.cf__need_session(p_code, p_token);
  select coalesce(jsonb_agg(x order by x->>'submitted_at' desc), '[]'::jsonb) into v_rows
    from (
      select jsonb_build_object(
        'id', s.id,
        'doc_no', s.doc_no,
        'submitted_at', s.submitted_at,
        'student_name', s.student_name,
        'birth_label', s.birth_label,
        'gender', s.gender,
        'parent_name', s.parent_name,
        'parent_phone', s.parent_phone,
        'portrait', s.portrait,
        'has_signature', (s.signature is not null and s.signature <> '')
      ) as x
      from public.consent_submissions s
      where s.academy_code = a.code
      order by s.submitted_at desc
      limit 500
    ) t;
  return jsonb_build_object('ok', true, 'records', v_rows);
end;
$$;

create or replace function public.cf_admin_get(p_code text, p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  a public.consent_academies;
  r jsonb;
begin
  a := public.cf__need_session(p_code, p_token);
  select to_jsonb(s) into r
    from public.consent_submissions s
   where s.id = p_id and s.academy_code = a.code;
  if r is null then raise exception '내역을 찾을 수 없습니다.'; end if;
  return jsonb_build_object('ok', true, 'record', r);
end;
$$;

create or replace function public.cf_admin_delete(p_code text, p_token text, p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  a public.consent_academies;
  v_n int;
begin
  a := public.cf__need_session(p_code, p_token);
  delete from public.consent_submissions
   where id = p_id and academy_code = a.code;
  get diagnostics v_n = row_count;
  if v_n = 0 then raise exception '내역을 찾을 수 없습니다.'; end if;
  return jsonb_build_object('ok', true);
end;
$$;

-- ---------------------------------------------------------------------------
-- 7) 본사(슈퍼관리자) — 가입 원장님(리드) 목록
-- ---------------------------------------------------------------------------
create or replace function public.cf_owner_list(p_key text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_hash text;
  v_rows jsonb;
begin
  select v into v_hash from public.consent_owner_config where k = 'key_hash';
  if v_hash is null or coalesce(p_key, '') = '' or crypt(p_key, v_hash) <> v_hash then
    raise exception '관리자 키가 맞지 않습니다.';
  end if;
  select coalesce(jsonb_agg(x order by x->>'created_at' desc), '[]'::jsonb) into v_rows
    from (
      select jsonb_build_object(
        'code', a.code,
        'name', a.name,
        'director', a.director,
        'phone', a.phone,
        'email', coalesce(a.email, ''),
        'retention', a.retention,
        'quota', a.quota,
        'is_unlimited', a.is_unlimited,
        'used', (select count(*) from public.consent_submissions s where s.academy_code = a.code),
        'created_at', a.created_at,
        'submissions', (select count(*) from public.consent_submissions s where s.academy_code = a.code)
      ) as x
      from public.consent_academies a
    ) t;
  return jsonb_build_object('ok', true, 'academies', v_rows);
end;
$$;

create or replace function public.cf_owner_delete_academy(p_key text, p_code text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_hash text;
  v_n int;
begin
  select v into v_hash from public.consent_owner_config where k = 'key_hash';
  if v_hash is null or coalesce(p_key, '') = '' or crypt(p_key, v_hash) <> v_hash then
    raise exception '관리자 키가 맞지 않습니다.';
  end if;
  delete from public.consent_academies where code = lower(btrim(coalesce(p_code, '')));
  get diagnostics v_n = row_count;
  if v_n = 0 then raise exception '학원을 찾을 수 없습니다.'; end if;
  return jsonb_build_object('ok', true);
end;
$$;

-- 본사 키 인증으로 학원의 건수(quota)를 즉시 추가한다. (건당 200원 충전 반영)
create or replace function public.cf_owner_add_credits(p_key text, p_academy_code text, p_add int)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions
as $$
declare
  v_hash text;
  v_code text := lower(btrim(coalesce(p_academy_code, '')));
  v_a public.consent_academies;
  v_used int;
begin
  select v into v_hash from public.consent_owner_config where k = 'key_hash';
  if v_hash is null or coalesce(p_key, '') = '' or crypt(p_key, v_hash) <> v_hash then
    raise exception '관리자 키가 맞지 않습니다.';
  end if;
  if p_add is null or p_add < 1 or p_add > 10000 then
    raise exception '충전 건수는 1~10,000건 사이로 입력해 주세요.';
  end if;
  update public.consent_academies
     set quota = quota + p_add,
         updated_at = now()
   where code = v_code
   returning * into v_a;
  if not found then raise exception '학원을 찾을 수 없습니다.'; end if;
  select count(*)::int into v_used from public.consent_submissions where academy_code = v_a.code;
  return jsonb_build_object(
    'ok', true,
    'academy', jsonb_build_object(
      'code', v_a.code,
      'name', v_a.name,
      'quota', v_a.quota,
      'is_unlimited', v_a.is_unlimited,
      'used', v_used,
      'remaining', case when v_a.is_unlimited then null else greatest(v_a.quota - v_used, 0) end
    )
  );
end;
$$;

-- ---------------------------------------------------------------------------
-- 8) 실행 권한 (함수만 anon 열기)
-- ---------------------------------------------------------------------------
grant execute on function public.cf_signup(text, text, text, text, text, text, text) to anon, authenticated;
grant execute on function public.cf_login(text, text) to anon, authenticated;
grant execute on function public.cf_me(text, text) to anon, authenticated;
grant execute on function public.cf_logout(text, text) to anon, authenticated;
grant execute on function public.cf_save_academy(text, text, text, text, text, text, jsonb) to anon, authenticated;
grant execute on function public.cf_academy(text) to anon, authenticated;
grant execute on function public.cf_submit(text, jsonb) to anon, authenticated;
grant execute on function public.cf_admin_list(text, text) to anon, authenticated;
grant execute on function public.cf_admin_get(text, text, uuid) to anon, authenticated;
grant execute on function public.cf_admin_delete(text, text, uuid) to anon, authenticated;
grant execute on function public.cf_owner_list(text) to anon, authenticated;
grant execute on function public.cf_owner_delete_academy(text, text) to anon, authenticated;
grant execute on function public.cf_owner_add_credits(text, text, int) to anon, authenticated;

-- ---------------------------------------------------------------------------
-- 9) 본사 슈퍼관리자 키 설정 — 실행할 때 실제 키로 바꿔 넣으세요.
--    (이미 설정된 키가 있으면 덮어쓰지 않습니다.)
-- ---------------------------------------------------------------------------
insert into public.consent_owner_config (k, v)
values ('key_hash', crypt('<OWNER_KEY>', gen_salt('bf', 10)))
on conflict (k) do nothing;

notify pgrst, 'reload schema';
