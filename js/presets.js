// Sample migrations for the playground. The password is an invented demo literal, not a credential.
const D = (...lines) => `${lines.join('\n')}\n`;

export const PRESETS = [
  {
    id: 'outage',
    label: 'Outage-Risk Postgres Migration',
    file: '20260301_orders.sql',
    dialect: 'postgres',
    blurb: 'A production change that rewrites a column, validates a check while holding the lock, builds an index in place, sets no lock timeout, and hardcodes a role password. Findings name the password line and hide the literal.',
    text: D(
      '-- Risky production change: a type rewrite, a validating check, and an in-place index.',
      'ALTER TABLE orders ALTER COLUMN status TYPE varchar(32);',
      'ALTER TABLE orders ADD CONSTRAINT orders_status_check CHECK (status <> \'\');',
      'CREATE INDEX orders_email_idx ON orders (email);',
      '',
      '-- The role password is a literal on its own so a fix diff of the statements above does not have to repeat it.',
      '-- spacer',
      '-- spacer',
      '-- spacer',
      '-- spacer',
      'ALTER ROLE app_login PASSWORD \'rotate-me-demo\';',
    ),
  },
  {
    id: 'trap',
    label: 'Transaction-Block Trap',
    file: '20260302_index_trap.sql',
    dialect: 'postgres',
    blurb: 'CREATE INDEX CONCURRENTLY inside BEGIN ... COMMIT is rejected by Postgres, and the DELETE that follows has no WHERE, so it locks every row.',
    text: D(
      "SET lock_timeout = '5s';",
      "SET statement_timeout = '60s';",
      'BEGIN;',
      'CREATE INDEX CONCURRENTLY orders_email_idx ON orders (email);',
      'COMMIT;',
      'DELETE FROM orders;',
    ),
  },
  {
    id: 'hardened',
    label: 'Hardened Safe Postgres Migration',
    file: '20260303_safe.sql',
    dialect: 'postgres',
    blurb: 'Timeouts are set, the new table is indexed in the same file, and the index on the existing table is built CONCURRENTLY. Zero findings.',
    text: D(
      "SET lock_timeout = '5s';",
      "SET statement_timeout = '60s';",
      'CREATE TABLE account_note (',
      '  id bigint PRIMARY KEY,',
      '  account_id bigint NOT NULL,',
      '  body text NOT NULL,',
      '  created_at timestamptz NOT NULL DEFAULT now()',
      ');',
      'CREATE INDEX account_note_account_idx ON account_note (account_id);',
      'CREATE INDEX CONCURRENTLY orders_email_idx ON orders (email);',
    ),
  },
  {
    id: 'sqlite',
    label: 'SQLite Migration',
    file: '20260304_sessions.sql',
    dialect: 'sqlite',
    blurb: 'The same CREATE INDEX is clean under SQLite. Switch the dialect to postgres and the lock, timeout and CONCURRENTLY findings appear.',
    text: D(
      '-- Sessions index as SQLite writes it. The same text is a lock risk on Postgres.',
      'CREATE INDEX sessions_user_idx ON sessions (user_id);',
    ),
  },
];

export const DEFAULT_PRESET = 'outage';
