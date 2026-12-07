# Safo


-- Фамилия Имя, группа 02-24
-- Безопасность (бюро «Пропуск»)
-- 2026-12-07

-- ============================================================
-- Часть 1. Своими словами (кратко)
-- ============================================================
-- 1) USAGE на схему даёт роли право заходить в схему и обращаться
--    к объектам внутри неё. Без USAGE роль не прочитает таблицу
--    даже если знает её имя и у неё есть SELECT на столбцы.
--
-- 2) CONNECT может быть истинным ещё до личного GRANT потому что
--    вход в учебную базу уже есть у PUBLIC. Проверка учитывает
--    это унаследованное право. Личная выдача видна в datacl
--    фрагментом pass_guard=c. REVOKE у PUBLIC не делаем иначе
--    закроем вход другим на общей базе.
--
-- 3) После SET ROLE видны не все строки потому что включён RLS
--    и политика badge_hall пускает роль pass_guard только в зону
--    холл (2 строки). Владелец таблицы по умолчанию обходит
--    политику и видит все 4 строки. Суперпользователь видит все
--    строки даже при FORCE. А обычный владелец после
--    FORCE ROW LEVEL SECURITY начинает подчиняться политике.

-- ============================================================
-- Снятие прошлой роли и чистка (повторный запуск)
-- ============================================================
RESET ROLE;
DROP SCHEMA IF EXISTS pass CASCADE;
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'pass_guard') THEN
    EXECUTE format('REVOKE CONNECT ON DATABASE %I FROM pass_guard', current_database());
    EXECUTE format('REVOKE %I FROM %I', 'pass_guard', session_user);
  END IF;
END
$$;
DROP ROLE IF EXISTS pass_guard;

-- ============================================================
-- Часть 2. Схема, таблица, роль
-- ============================================================
CREATE ROLE pass_guard NOLOGIN;

CREATE SCHEMA pass;

CREATE TABLE pass.badges (
  id          serial PRIMARY KEY,
  code        text NOT NULL UNIQUE,
  holder      text NOT NULL,
  zone        text NOT NULL,
  note_secret text
);

INSERT INTO pass.badges (code, holder, zone, note_secret) VALUES
  ('П-01', 'Иванов',    'холл',  'пропуск выдан в понедельник'),
  ('П-02', 'Петрова',   'холл',  'пропуск выдан во вторник'),
  ('П-03', 'Сидоров',   'архив', 'допуск уровень 2'),
  ('П-04', 'Кузнецова', 'архив', 'допуск уровень 3');

-- ============================================================
-- Часть 3. База и схема
-- ============================================================
DO $$
BEGIN
  EXECUTE format('GRANT CONNECT ON DATABASE %I TO pass_guard', current_database());
END
$$;

-- В datacl должен появиться фрагмент pass_guard=c
SELECT datname, datacl FROM pg_database WHERE datname = current_database();

-- До GRANT USAGE проверка должна дать false
SELECT has_schema_privilege('pass_guard', 'pass', 'USAGE') AS usage_before;

GRANT USAGE ON SCHEMA pass TO pass_guard;

-- После GRANT USAGE проверка должна дать true
SELECT has_schema_privilege('pass_guard', 'pass', 'USAGE') AS usage_after;

-- ============================================================
-- Часть 4. Столбцы и строки
-- ============================================================
GRANT SELECT (code, holder, zone) ON pass.badges TO pass_guard;

-- code открыт (true), note_secret закрыт (false)
SELECT
  has_column_privilege('pass_guard', 'pass.badges', 'code', 'SELECT')        AS code_select,
  has_column_privilege('pass_guard', 'pass.badges', 'note_secret', 'SELECT') AS note_secret_select;

ALTER TABLE pass.badges ENABLE ROW LEVEL SECURITY;

CREATE POLICY badge_hall ON pass.badges
  FOR SELECT
  TO pass_guard
  USING (zone = 'холл');

GRANT pass_guard TO CURRENT_USER;
SET ROLE pass_guard;

-- В роли pass_guard должно быть 2 строки
SELECT count(*) FROM pass.badges;

-- Номер, фамилия и зона этих двух строк. note_secret не трогаем.
SELECT code, holder, zone FROM pass.badges;

RESET ROLE;

-- FORCE подчиняет владельца политике, NO FORCE возвращает как было.
-- Суперпользователь видит все строки и при FORCE.
-- Обычный владелец после FORCE начинает подчиняться политике.
ALTER TABLE pass.badges FORCE ROW LEVEL SECURITY;
ALTER TABLE pass.badges NO FORCE ROW LEVEL SECURITY;
