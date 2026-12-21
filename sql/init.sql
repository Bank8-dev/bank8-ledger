-- SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
-- SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
-- SPDX-FileCopyrightText: Copyright Contributors to the Bank8:Ledger
-- SPDX-License-Identifier: Apache-2.0

-- Bank8:Ledger - the service's own schema `ledger` (schema-per-service):
-- ledger_* domain tables + ledger.outbox / ledger.audit_journal producer
-- tables, all FORCE-RLS env-scoped.
--
-- The Bank8:Ledger-owned ledger.product_versions (WASM binary registry for Bank8:Ledger
-- product versions) and ledger.account_flags (set_flag directive) are defined
-- below - they are Bank8:Ledger concepts that reference ledger.products and
-- ledger.accounts, so they must live here (after those tables are created).

-- Bank8:Ledger accounts table
CREATE SCHEMA IF NOT EXISTS ledger;
CREATE TABLE IF NOT EXISTS ledger.accounts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    customer_id     UUID,
    product_id      UUID,
    account_type    TEXT NOT NULL CHECK (account_type IN ('customer', 'internal')),
    product_type    TEXT,
    nickname        TEXT,
    -- Generated per product and unique within the environment (CAP-4).
    -- Required by loan agreements, statements and every ISO 20022 message,
    -- so it is a real column rather than a presentation-layer convention.
    account_number  TEXT,
    status          TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'closed', 'frozen', 'pending', 'opening', 'closing', 'cancelled')),
    denomination    TEXT NOT NULL DEFAULT 'CAD',
    -- The currencies this account may hold (CAP-4). The primary
    -- `denomination` is always a member.
    permitted_denominations TEXT[] NOT NULL DEFAULT '{}',
    -- Joint-account holders (CAP-4). The owning `customer_id` is the
    -- primary party; stakeholders are additional parties with access.
    stakeholder_ids UUID[] NOT NULL DEFAULT '{}',
    -- A/P/L side of the account: ASSET grows with a credit, LIABILITY with
    -- a debit. Drives the sign of derived figures (outstanding debt).
    tside           TEXT NOT NULL DEFAULT 'LIABILITY'
        CHECK (tside IN ('ASSET', 'LIABILITY', 'UNKNOWN')),
    opened_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    closed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    resource_version INTEGER NOT NULL DEFAULT 1,
    deleted_at      TIMESTAMPTZ
);

-- CAP-4 additive columns: `CREATE TABLE IF NOT EXISTS` above is a no-op on a
-- database that already carries `ledger.accounts`, so every new column is
-- also declared idempotently here. These statements are safe on a fresh
-- schema (the columns already exist) and bring an existing one up to date.
ALTER TABLE ledger.accounts ADD COLUMN IF NOT EXISTS account_number TEXT;
ALTER TABLE ledger.accounts ADD COLUMN IF NOT EXISTS permitted_denominations TEXT[] NOT NULL DEFAULT '{}';
ALTER TABLE ledger.accounts ADD COLUMN IF NOT EXISTS stakeholder_ids UUID[] NOT NULL DEFAULT '{}';
ALTER TABLE ledger.accounts ADD COLUMN IF NOT EXISTS tside TEXT NOT NULL DEFAULT 'LIABILITY';
-- Widen the status vocabulary to the lifecycle the design documents
-- (PENDING/OPENING/CLOSING/CANCELLED were previously rejected).
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'accounts_status_check'
           AND conrelid = 'ledger.accounts'::regclass
    ) THEN
        ALTER TABLE ledger.accounts DROP CONSTRAINT accounts_status_check;
    END IF;
    ALTER TABLE ledger.accounts
        ADD CONSTRAINT accounts_status_check
        CHECK (status IN ('active', 'closed', 'frozen', 'pending', 'opening', 'closing', 'cancelled'));
EXCEPTION WHEN duplicate_object THEN
    NULL;
END $$;

CREATE INDEX IF NOT EXISTS idx_ledger_accounts_env ON ledger.accounts (env_id);
CREATE INDEX IF NOT EXISTS idx_ledger_accounts_customer ON ledger.accounts (customer_id) WHERE deleted_at IS NULL;

-- Account numbers are unique per environment when assigned (internal
-- plumbing accounts may legitimately have none).
CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_accounts_number
    ON ledger.accounts (env_id, account_number) WHERE account_number IS NOT NULL;

-- One live internal account per (env, product type, denomination, nickname).
--
-- The internal-account seed is check-then-insert and is called from two places
-- at once - the Bus consumer on `sentin8:sys:service:updated` and the
-- `list_accounts` self-heal - so a fresh environment raced itself and created
-- every plumbing account twice (672 rows where 336 are the seeded set). The
-- create handler already answers a unique violation as "internal account
-- nickname already exists"; there was simply no index behind it, so the
-- conflict never fired and the seed's `ON CONFLICT DO NOTHING` had nothing to
-- absorb. The index is the backstop that makes the seed idempotent under
-- concurrency, and it is scoped to live internal rows so a customer account
-- and a closed internal account are unaffected.
CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_internal_account_unique
    ON ledger.accounts (env_id, product_type, denomination, nickname)
    WHERE account_type = 'internal' AND deleted_at IS NULL AND nickname IS NOT NULL;

-- Account-number allocation for one environment.
--
-- The number is unique PER ENV (`idx_ledger_accounts_number`), but the
-- allocator's read must NOT be holder-scoped: a holder sees only their own
-- accounts, so the second customer in an env computed the number the first
-- already held and the INSERT failed on the unique index. SECURITY DEFINER
-- keeps the read outside RLS while returning only the next number - the
-- counter is bookkeeping, not customer data.
CREATE OR REPLACE FUNCTION public.sentin8_next_account_number(p_env_id UUID)
RETURNS TEXT
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ledger, public
AS $$
DECLARE
    v_max TEXT;
BEGIN
    SELECT max(account_number) INTO v_max
      FROM ledger.accounts
     WHERE env_id = p_env_id
       AND account_number IS NOT NULL
       AND deleted_at IS NULL;
    RETURN lpad(
        (COALESCE(NULLIF(regexp_replace(COALESCE(v_max, '0'), '\D', '', 'g'), ''), '0')::BIGINT + 1)::TEXT,
        10, '0');
END;
$$;

-- Bank8:Ledger products table
CREATE TABLE IF NOT EXISTS ledger.products (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    product_type    TEXT NOT NULL,
    name            TEXT NOT NULL,
    version         INTEGER NOT NULL DEFAULT 1,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('draft', 'active', 'deprecated')),
    parameters      JSONB NOT NULL DEFAULT '{}',
    modules         JSONB NOT NULL DEFAULT '[]',
    -- WHEN the deposit rate was last confirmed. Written only when a
    -- rate-bearing parameter (interest_rate or rate_tiers) changes to a
    -- different value, and by nothing else: a rename or an unrelated edit
    -- must not make an old rate look freshly confirmed. NULL until the
    -- product first carries a rate; a consumer treats NULL as never
    -- confirmed, for any staleness window. A reading is the rate plus this
    -- time - the two are one answer, never the rate alone.
    rate_confirmed_at TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    resource_version INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_ledger_products_env ON ledger.products (env_id);

-- Additive column: `CREATE TABLE IF NOT EXISTS` above is a no-op on a database
-- that already carries `ledger.products`, so the rate's confirmation time is
-- also declared idempotently here. Safe on a fresh schema (the column already
-- exists) and brings an existing one up to date.
ALTER TABLE ledger.products ADD COLUMN IF NOT EXISTS rate_confirmed_at TIMESTAMPTZ;

-- Bank8:Ledger postings table - posting instruction batches
CREATE TABLE IF NOT EXISTS ledger.postings (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    batch_id        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected', 'processing')),
    idempotency_key TEXT,
    instruction_count INTEGER NOT NULL DEFAULT 0,
    correlation_id  TEXT,
    created_by       TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at    TIMESTAMPTZ,
    resource_version INTEGER NOT NULL DEFAULT 1
);

CREATE INDEX IF NOT EXISTS idx_ledger_postings_env ON ledger.postings (env_id);
-- Idempotency: a partial UNIQUE index closes the SELECT-then-INSERT race -
-- concurrent batches with the same key collide on insert and the ON CONFLICT
-- clause returns the original row (posting engine §4.1).
CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_postings_idempotency
    ON ledger.postings (env_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

-- Bank8:Ledger posting instructions (individual debits/credits within a batch)
CREATE TABLE IF NOT EXISTS ledger.posting_instructions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    posting_id      UUID NOT NULL REFERENCES ledger.postings(id),
    instruction_type TEXT NOT NULL,
    debit_account   UUID NOT NULL,
    credit_account  UUID NOT NULL,
    -- CAP-2: the balance address each leg lands on. `DEFAULT` is the live
    -- position; `ACCRUED` is where interest is parked before it is applied.
    -- Without this an accrual had nowhere to go and was silently dropped.
    debit_address   TEXT NOT NULL DEFAULT 'DEFAULT',
    credit_address  TEXT NOT NULL DEFAULT 'DEFAULT',
    -- CAP-5: 28,10 like transactions - 20,2 lost interest cents.
    amount          NUMERIC(28,10) NOT NULL,
    denomination    TEXT NOT NULL DEFAULT 'CAD',
    value_timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- The bank's day the movement is booked to: the business-date cursor at
    -- the moment the posting was accepted. A backdated value timestamp is
    -- refused against this day, and the day never moves backwards.
    business_date   DATE NOT NULL DEFAULT CURRENT_DATE,
    status          TEXT NOT NULL DEFAULT 'pending',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ledger_posting_instructions_posting ON ledger.posting_instructions (posting_id);

-- Bank8:Ledger balances table (materialized view of current balances)
CREATE TABLE IF NOT EXISTS ledger.balances (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    account_id      UUID NOT NULL,
    denomination    TEXT NOT NULL DEFAULT 'CAD',
    address         TEXT NOT NULL DEFAULT 'DEFAULT',
    phase           TEXT NOT NULL DEFAULT 'COMMITTED',
    -- CAP-5: one money scale across the vertical.
    amount          NUMERIC(28,10) NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, denomination, address, phase)
);

CREATE INDEX IF NOT EXISTS idx_ledger_balances_account ON ledger.balances (account_id);

-- CAP-2 / CAP-5 additive changes. `CREATE TABLE IF NOT EXISTS` is a no-op on
-- an existing database, so the new columns are declared idempotently and the
-- money columns widened to the vertical's single scale (28,10).
ALTER TABLE ledger.posting_instructions
    ADD COLUMN IF NOT EXISTS debit_address  TEXT NOT NULL DEFAULT 'DEFAULT';
ALTER TABLE ledger.posting_instructions
    ADD COLUMN IF NOT EXISTS credit_address TEXT NOT NULL DEFAULT 'DEFAULT';
ALTER TABLE ledger.posting_instructions
    ADD COLUMN IF NOT EXISTS business_date DATE NOT NULL DEFAULT CURRENT_DATE;
CREATE INDEX IF NOT EXISTS idx_ledger_posting_instructions_business_date
    ON ledger.posting_instructions (env_id, business_date);
ALTER TABLE ledger.posting_instructions
    ALTER COLUMN amount TYPE NUMERIC(28,10);
ALTER TABLE ledger.balances
    ALTER COLUMN amount TYPE NUMERIC(28,10);

-- CAP-2: per-account accrued interest, keyed per calendar day so a Cron
-- retry can never double-accrue. The application run consumes the unapplied
-- rows and clears them through a real ACCRUED -> DEFAULT posting.
CREATE TABLE IF NOT EXISTS ledger.accruals (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    account_id      UUID NOT NULL REFERENCES ledger.accounts(id),
    accrual_date    DATE NOT NULL,
    amount          NUMERIC(28,10) NOT NULL DEFAULT 0,
    denomination    TEXT NOT NULL DEFAULT 'CAD',
    applied         BOOLEAN NOT NULL DEFAULT false,
    applied_at      TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, accrual_date)
);
CREATE INDEX IF NOT EXISTS idx_ledger_accruals_unapplied
    ON ledger.accruals (env_id, account_id) WHERE applied = false;

-- Bank8:Ledger schedules table
CREATE TABLE IF NOT EXISTS ledger.schedules (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    account_id      UUID,
    schedule_type   TEXT NOT NULL,
    cron_expression TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active',
    last_run_at     TIMESTAMPTZ,
    next_run_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Bank8:Ledger jobs table
CREATE TABLE IF NOT EXISTS ledger.jobs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    schedule_id     UUID,
    job_type        TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'running', 'completed', 'failed', 'overridden')),
    started_at      TIMESTAMPTZ,
    completed_at    TIMESTAMPTZ,
    error_message   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Bank8:Ledger DLQ table
CREATE TABLE IF NOT EXISTS ledger.dlq (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    message_type    TEXT NOT NULL,
    payload         JSONB NOT NULL,
    error_message   TEXT NOT NULL,
    retry_count     INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Bank8:Ledger audit events
CREATE TABLE IF NOT EXISTS ledger.audit_events (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id      UUID NOT NULL DEFAULT '00000000-0000-0000-0000-000000000000',
    actor_user_id       TEXT,
    action              TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id  TEXT,
    correlation_id      TEXT,
    timestamp           TIMESTAMPTZ NOT NULL DEFAULT now(),
    schema_version      TEXT NOT NULL DEFAULT '1.0'
);

CREATE INDEX IF NOT EXISTS idx_ledger_audit_env ON ledger.audit_events (env_id);

-- ──────────────────────────────────────────────────────────────────────────
-- Bank8:Ledger extended tables - flags, restrictions, parameters, customers,
-- product version configs, calendars, transactions, statements, account
-- schedule associations.
-- Stories 10.1.22-10.1.43.

-- Bank8:Ledger customers table
CREATE TABLE IF NOT EXISTS ledger.customers (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    -- Party type (F8 institution scout): 'person' = a human customer
    -- (optionally linked to a Sentin8:Auth user); 'institution' = the bank
    -- itself in this env (one per env, created by seed_internal_accounts -
    -- owns the internal chart-of-accounts so customer_id is never NULL);
    -- 'business' = a business customer that is neither a
    -- person nor the bank itself - it may own an account and a debit card
    -- like any customer. The institution row NEVER links an auth user
    -- (sentin8_auth_user_id stays NULL) so the §4.3c holder subquery can
    -- never match it - it is structurally invisible to customers.
    -- account_type remains the enforcement discriminator; customer_type is
    -- modeling + audit.
    customer_type   TEXT NOT NULL DEFAULT 'person' CHECK (customer_type IN ('person', 'institution', 'business')),
    -- Sentin8:Auth user link (Epic 15.6). Nullable - customers often exist before
    -- they sign up (in-branch onboarding, KYC import). Stamped by Bank8:Ledger
    -- `POST /v1/customers/{id}/link-auth` when the customer completes Sentin8:Auth
    -- sign-up. Used by holder-scoped RLS (§4.3c) to admit customer-realm
    -- callers. Unique within (env_id) so two customers in the same
    -- env can't claim the same Sentin8:Auth user.
    sentin8_auth_user_id   UUID,
    display_name    TEXT NOT NULL,
    email           TEXT,
    phone           TEXT,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'inactive', 'deceased')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    resource_version INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_ledger_customers_env ON ledger.customers (env_id);
CREATE INDEX IF NOT EXISTS idx_ledger_customers_sentin8_auth_user ON ledger.customers (sentin8_auth_user_id) WHERE sentin8_auth_user_id IS NOT NULL;
-- Partial unique index: only non-NULL sentin8_auth_user_id enforces uniqueness within
-- (env_id). NULL rows (pre-auth customers) are exempt - multiple
-- customers can have sentin8_auth_user_id IS NULL in the same env.
CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_customers_sentin8_auth_user_uniq
    ON ledger.customers (env_id, sentin8_auth_user_id)
    WHERE sentin8_auth_user_id IS NOT NULL;

CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_customers_sentin8_auth_user_uniq
    ON ledger.customers (env_id, sentin8_auth_user_id)
    WHERE sentin8_auth_user_id IS NOT NULL;

-- F8 institution scout: exactly ONE institution party per env (the bank
-- itself). Partial unique index - only rows with customer_type='institution'
-- participate, so any number of person customers remain allowed.
CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_customers_institution_uniq
    ON ledger.customers (env_id)
    WHERE customer_type = 'institution';

-- Widen the party vocabulary to include a business customer.
-- The CREATE above already carries it on a fresh schema; this upgrades an
-- already-provisioned database idempotently.
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname = 'customers_customer_type_check'
           AND conrelid = 'ledger.customers'::regclass
    ) THEN
        ALTER TABLE ledger.customers DROP CONSTRAINT customers_customer_type_check;
    END IF;
    ALTER TABLE ledger.customers
        ADD CONSTRAINT customers_customer_type_check
        CHECK (customer_type IN ('person', 'institution', 'business'));
EXCEPTION WHEN duplicate_object THEN
    NULL;
END $$;

-- Bank8:Ledger flag definitions
CREATE TABLE IF NOT EXISTS ledger.flag_definitions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    flag_name       TEXT NOT NULL,
    required_flag_level TEXT NOT NULL DEFAULT 'ACCOUNT' CHECK (required_flag_level IN ('CUSTOMER', 'ACCOUNT')),
    flag_visibility TEXT NOT NULL DEFAULT 'PRIVATE',
    is_active       BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, flag_name)
);
CREATE INDEX IF NOT EXISTS idx_ledger_flag_definitions_env ON ledger.flag_definitions (env_id);

-- Bank8:Ledger flags (account or customer level)
CREATE TABLE IF NOT EXISTS ledger.flags (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    flag_definition_id UUID NOT NULL REFERENCES ledger.flag_definitions(id),
    account_id      UUID REFERENCES ledger.accounts(id),
    customer_id     UUID REFERENCES ledger.customers(id),
    value           TEXT NOT NULL DEFAULT 'ON' CHECK (value IN ('ON', 'OFF')),
    effective_timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    expiry_timestamp    TIMESTAMPTZ,
    is_backdated    BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (account_id IS NOT NULL OR customer_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_ledger_flags_account ON ledger.flags (account_id) WHERE account_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_ledger_flags_customer ON ledger.flags (customer_id) WHERE customer_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_ledger_flags_definition ON ledger.flags (flag_definition_id);

-- Bank8:Ledger restriction definitions
CREATE TABLE IF NOT EXISTS ledger.restriction_definitions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    action          TEXT NOT NULL CHECK (action IN ('PREVENT_DEBIT', 'PREVENT_CREDIT', 'PREVENT_CLOSURE', 'PREVENT_ACCOUNT_UPDATE', 'PREVENT_ACCOUNT_CONVERSION')),
    description     TEXT,
    is_active       BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ledger_restriction_defs_env ON ledger.restriction_definitions (env_id);

-- Bank8:Ledger restriction sets (applied to accounts or customers)
CREATE TABLE IF NOT EXISTS ledger.restriction_sets (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    restriction_definition_id UUID NOT NULL REFERENCES ledger.restriction_definitions(id),
    account_id      UUID REFERENCES ledger.accounts(id),
    customer_id     UUID REFERENCES ledger.customers(id),
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'expired', 'overridden')),
    effective_timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    expiry_timestamp    TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (account_id IS NOT NULL OR customer_id IS NOT NULL)
);
CREATE INDEX IF NOT EXISTS idx_ledger_restriction_sets_account ON ledger.restriction_sets (account_id) WHERE account_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_ledger_restriction_sets_customer ON ledger.restriction_sets (customer_id) WHERE customer_id IS NOT NULL;

-- Bank8:Ledger parameters (template/instance/derived definitions)
CREATE TABLE IF NOT EXISTS ledger.parameters (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    name            TEXT NOT NULL,
    description     TEXT,
    is_instance     BOOLEAN NOT NULL DEFAULT false,
    is_template     BOOLEAN NOT NULL DEFAULT true,
    is_derived      BOOLEAN NOT NULL DEFAULT false,
    data_type       TEXT NOT NULL DEFAULT 'string',
    constraints     JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, name)
);
CREATE INDEX IF NOT EXISTS idx_ledger_parameters_env ON ledger.parameters (env_id);

-- Bank8:Ledger parameter values (hierarchical: account > hierarchy node > global)
CREATE TABLE IF NOT EXISTS ledger.parameter_values (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    parameter_id    UUID NOT NULL REFERENCES ledger.parameters(id),
    account_id      UUID REFERENCES ledger.accounts(id),
    hierarchy_node_id UUID,
    is_global       BOOLEAN NOT NULL DEFAULT false,
    value           JSONB NOT NULL,
    effective_from_timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    effective_to_timestamp   TIMESTAMPTZ,
    is_backdated    BOOLEAN NOT NULL DEFAULT false,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ledger_param_values_param ON ledger.parameter_values (parameter_id);
CREATE INDEX IF NOT EXISTS idx_ledger_param_values_account ON ledger.parameter_values (account_id) WHERE account_id IS NOT NULL;

-- Bank8:Ledger parameter value hierarchy nodes (tree up to 7 layers)
CREATE TABLE IF NOT EXISTS ledger.parameter_value_hierarchy_nodes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    parent_id       UUID REFERENCES ledger.parameter_value_hierarchy_nodes(id),
    name            TEXT NOT NULL,
    layer           INTEGER NOT NULL DEFAULT 0,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ledger_hierarchy_nodes_env ON ledger.parameter_value_hierarchy_nodes (env_id);
CREATE INDEX IF NOT EXISTS idx_ledger_hierarchy_nodes_parent ON ledger.parameter_value_hierarchy_nodes (parent_id) WHERE parent_id IS NOT NULL;

-- Bank8:Ledger product versions (extends ledger.products with versioned configurations)
CREATE TABLE IF NOT EXISTS ledger.product_versions_ext (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    product_id      UUID NOT NULL REFERENCES ledger.products(id),
    version_number  INTEGER NOT NULL,
    tside           TEXT NOT NULL DEFAULT 'LIABILITY' CHECK (tside IN ('UNKNOWN', 'ASSET', 'LIABILITY')),
    create_account_template JSONB NOT NULL DEFAULT '{}',
    contract_modules JSONB NOT NULL DEFAULT '[]',
    supported_denominations TEXT[] NOT NULL DEFAULT '{}',
    parameters      JSONB NOT NULL DEFAULT '{}',
    expected_parameters JSONB NOT NULL DEFAULT '[]',
    adjustments_versioning_policy TEXT NOT NULL DEFAULT 'LATEST' CHECK (adjustments_versioning_policy IN ('HISTORIC', 'LATEST')),
    status          TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'active', 'deprecated')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (product_id, version_number)
);
CREATE INDEX IF NOT EXISTS idx_ledger_product_versions_ext_product ON ledger.product_versions_ext (product_id);

-- ──────────────────────────────────────────────────────────────────────────
-- Bank8:Ledger product versions (WASM binary metadata for Bank8:Ledger product versions).
-- Each product version contains a compiled WASM binary, the source language,
-- declared hooks, and parameter schemas. The WASM binary is executed by Sentin8:Func,
-- but the metadata is a Bank8:Ledger concept (it references ledger.products).
CREATE TABLE IF NOT EXISTS ledger.product_versions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    product_id      UUID NOT NULL REFERENCES ledger.products(id),
    version_label   TEXT NOT NULL,
    wasm_hash       TEXT NOT NULL,              -- sha256:hex…
    wasm_size       INTEGER NOT NULL,          -- bytes
    wasm_language   TEXT NOT NULL CHECK (wasm_language IN ('typescript', 'rust')),
    hooks           TEXT[] NOT NULL DEFAULT '{}',  -- ["pre_posting","post_posting",…]
    parameters      JSONB NOT NULL DEFAULT '{}',   -- { template: {...}, instance: {...} }
    description     TEXT,
    status          TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'active', 'deprecated')),
    uploaded_by     TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    resource_version INTEGER NOT NULL DEFAULT 1,
    UNIQUE (product_id, version_label)
);

CREATE INDEX IF NOT EXISTS idx_ledger_product_versions_env ON ledger.product_versions (env_id);
CREATE INDEX IF NOT EXISTS idx_ledger_product_versions_product ON ledger.product_versions (product_id);
CREATE INDEX IF NOT EXISTS idx_ledger_product_versions_active ON ledger.product_versions (product_id) WHERE status = 'active';

-- Bank8:Ledger account flags table - used by Sentin8:Func set_flag directive
CREATE TABLE IF NOT EXISTS ledger.account_flags (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    account_id      UUID NOT NULL REFERENCES ledger.accounts(id),
    flag_name       TEXT NOT NULL,
    flag_value      BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, flag_name)
);

CREATE INDEX IF NOT EXISTS idx_ledger_account_flags_account ON ledger.account_flags (account_id);

-- Bank8:Ledger calendars (EOD processing schedules)
CREATE TABLE IF NOT EXISTS ledger.calendars (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    name            TEXT NOT NULL,
    description     TEXT,
    timezone        TEXT NOT NULL DEFAULT 'UTC',
    is_active       BOOLEAN NOT NULL DEFAULT true,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, name)
);

-- Bank8:Ledger transactions (derived from postings for account history)
CREATE TABLE IF NOT EXISTS ledger.transactions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    account_id      UUID NOT NULL REFERENCES ledger.accounts(id),
    posting_id      UUID NOT NULL REFERENCES ledger.postings(id),
    instruction_id  UUID REFERENCES ledger.posting_instructions(id),
    amount          DECIMAL(28,10) NOT NULL,
    denomination    TEXT NOT NULL DEFAULT 'CAD',
    direction       TEXT NOT NULL CHECK (direction IN ('debit', 'credit')),
    description     TEXT,
    value_timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    booking_timestamp TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- The bank's day the movement is booked to (the posting instruction's
    -- day), so a statement reads the bank's days, never wall-clock slices.
    business_date   DATE NOT NULL DEFAULT CURRENT_DATE,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ledger_transactions_account ON ledger.transactions (account_id, value_timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_transactions_posting ON ledger.transactions (posting_id);
ALTER TABLE ledger.transactions
    ADD COLUMN IF NOT EXISTS business_date DATE NOT NULL DEFAULT CURRENT_DATE;
CREATE INDEX IF NOT EXISTS idx_ledger_transactions_business_date
    ON ledger.transactions (env_id, business_date);

-- Bank8:Ledger statements (generated monthly, stored in Sentin8:Buck)
CREATE TABLE IF NOT EXISTS ledger.statements (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    account_id      UUID NOT NULL REFERENCES ledger.accounts(id),
    period_start    TIMESTAMPTZ NOT NULL,
    period_end      TIMESTAMPTZ NOT NULL,
    opening_balance DECIMAL(28,10) NOT NULL DEFAULT 0,
    closing_balance DECIMAL(28,10) NOT NULL DEFAULT 0,
    document_url    TEXT,
    document_format TEXT NOT NULL DEFAULT 'pdf' CHECK (document_format IN ('pdf', 'html')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ledger_statements_account ON ledger.statements (account_id, period_start DESC);

-- Bank8:Ledger account schedule associations (account ↔ schedule join)
CREATE TABLE IF NOT EXISTS ledger.account_schedule_assocs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id  UUID NOT NULL,
    account_id      UUID NOT NULL REFERENCES ledger.accounts(id),
    schedule_id     UUID NOT NULL REFERENCES ledger.schedules(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, schedule_id)
);
CREATE INDEX IF NOT EXISTS idx_ledger_account_schedule_assocs_account ON ledger.account_schedule_assocs (account_id);

-- ── LEDG-COMPLETE epic (2026-09-06) - new tables for the business API
-- completion (design §8.0). All env-scoped, RLS-enabled, no migration
-- code (new platform - re-seed via `vertical init`).

-- Journal events (LC-2): append-only hash-chained journal. INSERT-only
-- at the SQL level - no UPDATE/DELETE policy is created (append-only).
CREATE TABLE IF NOT EXISTS ledger.journal_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    resource_type   TEXT NOT NULL,
    resource_id     UUID NOT NULL,
    operation       TEXT NOT NULL,
    payload         JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_checksum   TEXT,
    checksum        TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ledger_journal_events_resource
    ON ledger.journal_events (env_id, resource_type, resource_id, created_at DESC);

-- Adjustments (LC-3): retroactive recomputation of account state.
CREATE TABLE IF NOT EXISTS ledger.adjustments (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id              UUID NOT NULL,
    account_id          UUID NOT NULL REFERENCES ledger.accounts(id),
    reason              TEXT NOT NULL,
    effective_date      TIMESTAMPTZ NOT NULL,
    status              TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','applied','failed')),
    correction_batch_id UUID REFERENCES ledger.postings(id),
    error_message       TEXT,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ledger_adjustments_account
    ON ledger.adjustments (env_id, account_id, created_at DESC);

-- Plans (LC-8): bundled product terms across accounts.
CREATE TABLE IF NOT EXISTS ledger.plans (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    name            TEXT NOT NULL,
    product_type    TEXT,
    parameters      JSONB NOT NULL DEFAULT '{}'::jsonb,
    modules         JSONB NOT NULL DEFAULT '[]'::jsonb,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','open','closed')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, name)
);
CREATE TABLE IF NOT EXISTS ledger.plan_assocs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    plan_id         UUID NOT NULL REFERENCES ledger.plans(id),
    account_id      UUID NOT NULL REFERENCES ledger.accounts(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (plan_id, account_id)
);
CREATE TABLE IF NOT EXISTS ledger.plan_migrations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    plan_id         UUID NOT NULL REFERENCES ledger.plans(id),
    from_plan_id    UUID REFERENCES ledger.plans(id),
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','completed','failed')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Processing groups (LC-5): timezone-offset EOD batching (Cron is UTC-only,
-- cron design §4.2a - offsets are ledger-side).
CREATE TABLE IF NOT EXISTS ledger.processing_groups (
    id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id                  UUID NOT NULL,
    name                    TEXT NOT NULL,
    utc_offset              TEXT NOT NULL DEFAULT 'UTC',
    eod_cut_off             TEXT NOT NULL DEFAULT '18:00',
    grace_period_minutes    INTEGER NOT NULL DEFAULT 0,
    paused                  BOOLEAN NOT NULL DEFAULT false,
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, name)
);

-- Calendar model completion (LC-6): events, periods, bookkeeping dates.
CREATE TABLE IF NOT EXISTS ledger.calendar_events (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    calendar_id     UUID NOT NULL REFERENCES ledger.calendars(id),
    event_date      DATE NOT NULL,
    event_type      TEXT NOT NULL CHECK (event_type IN ('HOLIDAY','WEEKEND','ROLL','PAUSE')),
    description     TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (calendar_id, event_date, event_type)
);
CREATE TABLE IF NOT EXISTS ledger.calendar_periods (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    calendar_id     UUID NOT NULL REFERENCES ledger.calendars(id),
    start_date      DATE NOT NULL,
    end_date        DATE NOT NULL,
    period_type     TEXT NOT NULL DEFAULT 'monthly',
    descriptor      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ledger.bookkeeping_dates (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    calendar_id     UUID NOT NULL REFERENCES ledger.calendars(id),
    effective_date  DATE NOT NULL,
    bookkeeping_date DATE NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (calendar_id, effective_date)
);

-- Schedule tags (LC-7): activation control for schedules.
CREATE TABLE IF NOT EXISTS ledger.schedule_tags (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    name            TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, name)
);
CREATE TABLE IF NOT EXISTS ledger.schedule_tag_assocs (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    tag_id          UUID NOT NULL REFERENCES ledger.schedule_tags(id),
    schedule_id     UUID NOT NULL REFERENCES ledger.schedules(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tag_id, schedule_id)
);
CREATE TABLE IF NOT EXISTS ledger.account_schedule_tags (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    account_id      UUID NOT NULL REFERENCES ledger.accounts(id),
    tag_id          UUID NOT NULL REFERENCES ledger.schedule_tags(id),
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, tag_id)
);

-- Payment devices (LC-13): card/device tokens attached to accounts.
CREATE TABLE IF NOT EXISTS ledger.payment_devices (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    account_id      UUID NOT NULL REFERENCES ledger.accounts(id),
    device_type     TEXT NOT NULL DEFAULT 'card',
    device_token_ref TEXT NOT NULL,          -- secret reference, never raw PAN
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended','revoked')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ledger_payment_devices_account
    ON ledger.payment_devices (env_id, account_id);

-- Account attributes (LC-13): per-account attribute values.
CREATE TABLE IF NOT EXISTS ledger.account_attributes (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    account_id      UUID NOT NULL REFERENCES ledger.accounts(id),
    attribute_key   TEXT NOT NULL,
    value           JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, attribute_key)
);

-- Global parameters (LC-11): env-wide parameter hierarchy.
-- Resolution order: global → product → account (instance).
CREATE TABLE IF NOT EXISTS ledger.global_parameters (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    name            TEXT NOT NULL,
    shape           JSONB NOT NULL DEFAULT '{}'::jsonb,
    value           JSONB NOT NULL DEFAULT 'null'::jsonb,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, name)
);

-- Supervisor contracts (LC-9): cross-account contracts (sweeps, rebalancing).
CREATE TABLE IF NOT EXISTS ledger.supervisor_contracts (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    name            TEXT NOT NULL,
    func_module_id  TEXT NOT NULL,           -- Sentin8:Func module (hook logic)
    member_account_ids JSONB NOT NULL DEFAULT '[]'::jsonb,
    parameters      JSONB NOT NULL DEFAULT '{}'::jsonb,
    status          TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','inactive')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, name)
);

-- Bulk batches (LC-15): account migrations + bulk account updates
-- (Sentin8 Jobs bulk-operations pattern).
CREATE TABLE IF NOT EXISTS ledger.account_migrations (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    source_system   TEXT,
    payload         JSONB NOT NULL DEFAULT '[]'::jsonb,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','completed','failed')),
    item_count      INTEGER NOT NULL DEFAULT 0,
    failed_count    INTEGER NOT NULL DEFAULT 0,
    error_message   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS ledger.account_update_batches (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    payload         JSONB NOT NULL DEFAULT '[]'::jsonb,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','completed','failed')),
    item_count      INTEGER NOT NULL DEFAULT 0,
    failed_item_count INTEGER NOT NULL DEFAULT 0,
    error_message   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Enable RLS on ALL tenant data tables (architecture-principles.md §4.3).
ALTER TABLE ledger.accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.accounts FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.products ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.products FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.postings ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.postings FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.posting_instructions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.posting_instructions FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.balances ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.balances FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.schedules FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.jobs FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.dlq ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.dlq FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.audit_events FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.customers ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.customers FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.flag_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.flag_definitions FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.flags ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.flags FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.restriction_definitions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.restriction_definitions FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.restriction_sets ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.restriction_sets FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.parameters ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.parameters FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.parameter_values ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.parameter_values FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.parameter_value_hierarchy_nodes ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.parameter_value_hierarchy_nodes FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.product_versions_ext ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.product_versions_ext FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.product_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.product_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_flags ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_flags FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.calendars ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.calendars FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.transactions FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.statements ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.statements FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_schedule_assocs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_schedule_assocs FORCE ROW LEVEL SECURITY;

-- LEDG-COMPLETE epic: RLS on the new tables (design §8.0).
ALTER TABLE ledger.journal_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.journal_events FORCE ROW LEVEL SECURITY;
-- Append-only: SELECT + INSERT policies only (no UPDATE/DELETE policy exists -
-- the journal is immutable; replay appends new rows, never rewrites).
DROP POLICY IF EXISTS journal_events_select ON ledger.journal_events;
CREATE POLICY journal_events_select ON ledger.journal_events FOR SELECT USING (
            sentin8_context_initialized()
            AND env_id = sentin8_current_env_id()
        );
DROP POLICY IF EXISTS journal_events_insert ON ledger.journal_events;
CREATE POLICY journal_events_insert ON ledger.journal_events FOR INSERT WITH CHECK (
            sentin8_context_initialized()
            AND env_id = sentin8_current_env_id()
        );
ALTER TABLE ledger.adjustments ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.adjustments FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.plans ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.plans FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.plan_assocs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.plan_assocs FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.plan_migrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.plan_migrations FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.processing_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.processing_groups FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.calendar_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.calendar_events FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.calendar_periods ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.calendar_periods FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.bookkeeping_dates ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.bookkeeping_dates FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.schedule_tags ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.schedule_tags FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.schedule_tag_assocs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.schedule_tag_assocs FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_schedule_tags ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_schedule_tags FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.payment_devices ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.payment_devices FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_attributes ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_attributes FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.global_parameters ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.global_parameters FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.supervisor_contracts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.supervisor_contracts FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_migrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_migrations FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_update_batches ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_update_batches FORCE ROW LEVEL SECURITY;

-- RLS policies (standard env pattern) - applied to ALL tenant tables.
DO $$
DECLARE
    tbl TEXT;
    tables TEXT[] := ARRAY[
        'ledger.accounts', 'ledger.products',
        'ledger.postings', 'ledger.posting_instructions',
        'ledger.balances', 'ledger.schedules',
        'ledger.jobs', 'ledger.dlq',
        'ledger.audit_events',
        'ledger.customers', 'ledger.flag_definitions',
        'ledger.flags', 'ledger.restriction_definitions',
        'ledger.restriction_sets',
        'ledger.parameters', 'ledger.parameter_values',
        'ledger.parameter_value_hierarchy_nodes', 'ledger.product_versions_ext',
        'ledger.product_versions', 'ledger.account_flags',
        'ledger.calendars', 'ledger.transactions', 'ledger.statements',
        'ledger.account_schedule_assocs',
        'ledger.adjustments', 'ledger.plans',
        'ledger.plan_assocs', 'ledger.plan_migrations',
        'ledger.processing_groups', 'ledger.calendar_events',
        'ledger.calendar_periods', 'ledger.bookkeeping_dates',
        'ledger.schedule_tags', 'ledger.schedule_tag_assocs',
        'ledger.account_schedule_tags', 'ledger.payment_devices',
        'ledger.account_attributes', 'ledger.global_parameters',
        'ledger.supervisor_contracts', 'ledger.account_migrations',
        'ledger.account_update_batches'
    ];
BEGIN
    FOREACH tbl IN ARRAY tables LOOP
        EXECUTE format('DROP POLICY IF EXISTS %1$I_select ON %2$s;
CREATE POLICY %1$I_select ON %2$s FOR SELECT USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())', split_part(tbl, '.', 2), tbl);
        EXECUTE format('DROP POLICY IF EXISTS %1$I_insert ON %2$s;
CREATE POLICY %1$I_insert ON %2$s FOR INSERT WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id())', split_part(tbl, '.', 2), tbl);
        EXECUTE format('DROP POLICY IF EXISTS %1$I_update ON %2$s;
CREATE POLICY %1$I_update ON %2$s FOR UPDATE USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())', split_part(tbl, '.', 2), tbl);
        EXECUTE format('DROP POLICY IF EXISTS %1$I_delete ON %2$s;
CREATE POLICY %1$I_delete ON %2$s FOR DELETE USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())', split_part(tbl, '.', 2), tbl);
    END LOOP;
END $$;

-- Enable + FORCE RLS on tables in the loop that were missing it
ALTER TABLE ledger.product_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.product_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_flags ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_flags FORCE ROW LEVEL SECURITY;

-- Enable + FORCE RLS on tables with env_id that were missing RLS entirely
ALTER TABLE ledger.postings ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.postings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS postings_select ON ledger.postings;
CREATE POLICY postings_select ON ledger.postings FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS postings_insert ON ledger.postings;
CREATE POLICY postings_insert ON ledger.postings FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS postings_update ON ledger.postings;
CREATE POLICY postings_update ON ledger.postings FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS postings_delete ON ledger.postings;
CREATE POLICY postings_delete ON ledger.postings FOR DELETE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE ledger.posting_instructions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.posting_instructions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS posting_instructions_select ON ledger.posting_instructions;
CREATE POLICY posting_instructions_select ON ledger.posting_instructions FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS posting_instructions_insert ON ledger.posting_instructions;
CREATE POLICY posting_instructions_insert ON ledger.posting_instructions FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS posting_instructions_update ON ledger.posting_instructions;
CREATE POLICY posting_instructions_update ON ledger.posting_instructions FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS posting_instructions_delete ON ledger.posting_instructions;
CREATE POLICY posting_instructions_delete ON ledger.posting_instructions FOR DELETE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE ledger.balances ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.balances FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS balances_select ON ledger.balances;
CREATE POLICY balances_select ON ledger.balances FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- CAP-2: accrued interest is env-scoped like every other ledger row.
ALTER TABLE ledger.accruals ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.accruals FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS accruals_dml ON ledger.accruals;
CREATE POLICY accruals_dml ON ledger.accruals
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE ledger.schedules ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.schedules FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS schedules_select ON ledger.schedules;
CREATE POLICY schedules_select ON ledger.schedules FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS schedules_insert ON ledger.schedules;
CREATE POLICY schedules_insert ON ledger.schedules FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS schedules_update ON ledger.schedules;
CREATE POLICY schedules_update ON ledger.schedules FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS schedules_delete ON ledger.schedules;
CREATE POLICY schedules_delete ON ledger.schedules FOR DELETE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE ledger.jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.jobs FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS jobs_select ON ledger.jobs;
CREATE POLICY jobs_select ON ledger.jobs FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS jobs_insert ON ledger.jobs;
CREATE POLICY jobs_insert ON ledger.jobs FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS jobs_update ON ledger.jobs;
CREATE POLICY jobs_update ON ledger.jobs FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS jobs_delete ON ledger.jobs;
CREATE POLICY jobs_delete ON ledger.jobs FOR DELETE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE ledger.dlq ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.dlq FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS dlq_select ON ledger.dlq;
CREATE POLICY dlq_select ON ledger.dlq FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS dlq_insert ON ledger.dlq;
CREATE POLICY dlq_insert ON ledger.dlq FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS dlq_update ON ledger.dlq;
CREATE POLICY dlq_update ON ledger.dlq FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS dlq_delete ON ledger.dlq;
CREATE POLICY dlq_delete ON ledger.dlq FOR DELETE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

ALTER TABLE ledger.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.audit_events FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_events_select ON ledger.audit_events;
CREATE POLICY audit_events_select ON ledger.audit_events FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS audit_events_insert ON ledger.audit_events;
CREATE POLICY audit_events_insert ON ledger.audit_events FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- Holder-scoped RLS policies (§4.3c - customer-held records; Option A revision).
-- ledger.accounts, ledger.flags, ledger.restriction_sets carry customer_id.
-- ALL human callers (customers AND staff) see only rows held by a customer linked to
-- their Sentin8:Auth user. `holder:view-all` is M2M-ONLY (architecture-principles
-- §4.3c revision, §4.3f): the branch is gated on token_tp = 'm2m' so a leaked
-- user-role grant cannot activate env-wide visibility. Staff access to customer
-- data goes through CIBA delegation - which mints a normal customer token.
-- These DROP + REPLACE the standard env policies created by the loop above.
ALTER TABLE ledger.accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.accounts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS accounts_select ON ledger.accounts;
CREATE POLICY accounts_select ON ledger.accounts FOR SELECT USING (
            sentin8_context_initialized()
            AND (
                (sentin8_has_scope('sentin8:holder:view-all') = FALSE
                    AND env_id = sentin8_current_env_id()
                    AND customer_id IN (
                      SELECT id FROM ledger.customers
                      WHERE sentin8_auth_user_id = sentin8_current_sentin8_auth_user_id()
                    ))
                OR (sentin8_current_token_tp() = 'm2m'
                    AND env_id = sentin8_current_env_id()
                    AND (
                        sentin8_has_scope('sentin8:holder:view-all')
                        OR sentin8_has_scope('bank8:ledger:accounts:read')
                    ))
                -- Staff-override branch (isolation-design §10.1): the
                -- handler validated the caller's org relationship and
                -- stamped the request - counterparty plumbing (internal
                -- accounts) in the overridden env is readable for this
                -- transaction only. Never exposes customer rows.
                OR (current_setting('app.staff_override', TRUE) = 'true'
                    AND env_id = sentin8_current_env_id())
            )
        );
DROP POLICY IF EXISTS accounts_insert ON ledger.accounts;
CREATE POLICY accounts_insert ON ledger.accounts FOR INSERT WITH CHECK (
            sentin8_context_initialized()
            AND env_id = sentin8_current_env_id()
        );
DROP POLICY IF EXISTS accounts_update ON ledger.accounts;
CREATE POLICY accounts_update ON ledger.accounts FOR UPDATE USING (
            sentin8_context_initialized()
            AND env_id = sentin8_current_env_id()
        );
DROP POLICY IF EXISTS accounts_delete ON ledger.accounts;
CREATE POLICY accounts_delete ON ledger.accounts FOR DELETE USING (
            sentin8_context_initialized()
            AND env_id = sentin8_current_env_id()
        );

DROP POLICY IF EXISTS flags_select ON ledger.flags;
CREATE POLICY flags_select ON ledger.flags FOR SELECT USING (
            sentin8_context_initialized()
            AND (
                (sentin8_has_scope('sentin8:holder:view-all') = FALSE
                    AND env_id = sentin8_current_env_id()
                    AND customer_id IN (
                      SELECT id FROM ledger.customers
                      WHERE sentin8_auth_user_id = sentin8_current_sentin8_auth_user_id()
                    ))
                OR (sentin8_has_scope('sentin8:holder:view-all')
                    AND sentin8_current_token_tp() = 'm2m'
                    AND env_id = sentin8_current_env_id())
            )
        );
DROP POLICY IF EXISTS flags_insert ON ledger.flags;
CREATE POLICY flags_insert ON ledger.flags FOR INSERT WITH CHECK (
            sentin8_context_initialized()
            AND env_id = sentin8_current_env_id()
        );
DROP POLICY IF EXISTS flags_update ON ledger.flags;
CREATE POLICY flags_update ON ledger.flags FOR UPDATE USING (
            sentin8_context_initialized()
            AND env_id = sentin8_current_env_id()
        );
DROP POLICY IF EXISTS flags_delete ON ledger.flags;
CREATE POLICY flags_delete ON ledger.flags FOR DELETE USING (
            sentin8_context_initialized()
            AND env_id = sentin8_current_env_id()
        );

DROP POLICY IF EXISTS restriction_sets_select ON ledger.restriction_sets;
CREATE POLICY restriction_sets_select ON ledger.restriction_sets FOR SELECT USING (
            sentin8_context_initialized()
            AND (
                (sentin8_has_scope('sentin8:holder:view-all') = FALSE
                    AND env_id = sentin8_current_env_id()
                    AND customer_id IN (
                      SELECT id FROM ledger.customers
                      WHERE sentin8_auth_user_id = sentin8_current_sentin8_auth_user_id()
                    ))
                OR (sentin8_has_scope('sentin8:holder:view-all')
                    AND sentin8_current_token_tp() = 'm2m'
                    AND env_id = sentin8_current_env_id())
            )
        );
DROP POLICY IF EXISTS restriction_sets_insert ON ledger.restriction_sets;
CREATE POLICY restriction_sets_insert ON ledger.restriction_sets FOR INSERT WITH CHECK (
            sentin8_context_initialized()
            AND env_id = sentin8_current_env_id()
        );
DROP POLICY IF EXISTS restriction_sets_update ON ledger.restriction_sets;
CREATE POLICY restriction_sets_update ON ledger.restriction_sets FOR UPDATE USING (
            sentin8_context_initialized()
            AND env_id = sentin8_current_env_id()
        );
DROP POLICY IF EXISTS restriction_sets_delete ON ledger.restriction_sets;
CREATE POLICY restriction_sets_delete ON ledger.restriction_sets FOR DELETE USING (
            sentin8_context_initialized()
            AND env_id = sentin8_current_env_id()
        );

-- ── Per-service role grants + search_path (F1 - §4.3e) ──────────────────
-- The ledger connects via its own PostgreSQL role (bank8_ledger_service,
-- created + granted by `sentin8-cli vertical enroll` from this service's
-- --print-registration --section=pg_roles). RLS only ENFORCES when the
-- service does NOT bypass it - the superuser and NOBYPASSRLS-violating
-- roles make every policy above inert. These grants give the role table
-- access; the RLS policies scope the rows.
-- The search_path puts the service's OWN schema FIRST (outbox/audit_journal
-- resolution for the shell's relay + journal pusher; unqualified ledger_*
-- domain tables resolve here too), then public (RLS helpers). The
-- `vertical enroll` never-clobber block preserves this role-level setting.

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank8_ledger_service') THEN
        ALTER ROLE bank8_ledger_service SET search_path = ledger, public;
        GRANT USAGE ON SCHEMA ledger TO bank8_ledger_service;
        GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ledger TO bank8_ledger_service;
        GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ledger TO bank8_ledger_service;
    END IF;
END $$;

-- ── Local outbox (DBX, architecture-principles §6.7) ─────────────────────
-- Producer path: ledger rows are appended to the outbox in the SAME
-- transaction as the domain change; the shell's post-commit relay pushes
-- them to Bus POST /v1/produce (idempotency_key = row id).
-- Generated from sentin8-outbox::outbox_table_sql("ledger").
CREATE TABLE IF NOT EXISTS ledger.outbox (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    event_type      TEXT NOT NULL,
    stream_family   TEXT NOT NULL,
    payload         JSONB NOT NULL,
    publisher_id_token  TEXT,
    publisher_subject   TEXT,
    relayed         BOOLEAN NOT NULL DEFAULT false,
    relayed_at      TIMESTAMPTZ,
    relay_attempts  INT NOT NULL DEFAULT 0,
    next_retry_at   TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_outbox_unrelayed
    ON ledger.outbox (created_at) WHERE relayed = false;
ALTER TABLE ledger.outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.outbox FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS outbox_select ON ledger.outbox;
CREATE POLICY outbox_select ON ledger.outbox FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_insert ON ledger.outbox;
CREATE POLICY outbox_insert ON ledger.outbox FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS outbox_update ON ledger.outbox;
CREATE POLICY outbox_update ON ledger.outbox FOR UPDATE
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
CREATE OR REPLACE FUNCTION ledger.ledger_notify_outbox() RETURNS TRIGGER
LANGUAGE plpgsql AS $fn$
BEGIN
    PERFORM pg_notify('ledger_outbox_changed', '');
    RETURN NEW;
END;
$fn$;
DROP TRIGGER IF EXISTS outbox_notify_trigger ON ledger.outbox;
CREATE TRIGGER outbox_notify_trigger
    AFTER INSERT ON ledger.outbox
    FOR EACH ROW
    EXECUTE FUNCTION ledger.ledger_notify_outbox();

-- ── Local audit journal (DBX §6.8) ────────────────────────────────────────
-- Spill journal for the canonical audit push: rows written same-tx as the
-- domain change, pushed to Sys POST /v1/audit (sentin8:sys:audit:write), then
-- marked pushed. A Sys outage never drops audit.
-- Generated from sentin8-audit::audit_journal_sql("ledger").
CREATE TABLE IF NOT EXISTS ledger.audit_journal (
    id              UUID PRIMARY KEY,
    env_id          UUID NOT NULL,
    action          TEXT NOT NULL,
    target_resource_type TEXT,
    target_resource_id    TEXT,
    actor_user_id   TEXT,
    actor_subject_type TEXT,
    severity        TEXT NOT NULL DEFAULT 'info',
    correlation_id  TEXT,
    before_state    JSONB,
    after_state     JSONB,
    details         JSONB,
    pushed          BOOLEAN NOT NULL DEFAULT false,
    pushed_at       TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_ledger_audit_journal_unpushed
    ON ledger.audit_journal (created_at) WHERE pushed = false;
ALTER TABLE ledger.audit_journal ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.audit_journal FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS audit_journal_dml ON ledger.audit_journal;
CREATE POLICY audit_journal_dml ON ledger.audit_journal
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- Outbox + journal role grants (same F1 pattern as the table grants above).
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank8_ledger_service') THEN
        GRANT USAGE ON SCHEMA ledger TO bank8_ledger_service;
        GRANT SELECT, INSERT, UPDATE ON ALL TABLES IN SCHEMA ledger TO bank8_ledger_service;
    END IF;
END $$;

-- ── LEDG-1: end-of-day balance history ────────────────────────────────────
--
-- `balances` holds only the CURRENT position. Statements, interest
-- calculations, and any "what was my balance on the 3rd?" question need the
-- position as it stood at a business date, which cannot be reconstructed from
-- a mutable row. This table is that history.
--
-- Invariants:
--   * one snapshot per (account, denomination, address, phase, business_date)
--     so re-running the close for a date converges instead of duplicating;
--   * snapshots are append-only - a closed business date is history, and an
--     UPDATE would silently rewrite a statement a customer already received;
--   * the row is written by the EOD close, never by the posting path (no
--     latency added to the money path).

CREATE TABLE IF NOT EXISTS ledger.balance_snapshots (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    account_id      UUID NOT NULL,
    denomination    TEXT NOT NULL,
    address         TEXT NOT NULL DEFAULT 'DEFAULT',
    phase           TEXT NOT NULL DEFAULT 'COMMITTED',
    business_date   DATE NOT NULL,
    -- The same NUMERIC(28,10) scale as `balances` (CAP-5).
    amount          NUMERIC(28,10) NOT NULL,
    -- Which close produced this row, for audit and for targeted re-runs.
    processing_group_id UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, denomination, address, phase, business_date)
);

CREATE INDEX IF NOT EXISTS idx_ledger_snapshots_env_date
    ON ledger.balance_snapshots (env_id, business_date DESC);
CREATE INDEX IF NOT EXISTS idx_ledger_snapshots_account
    ON ledger.balance_snapshots (env_id, account_id, business_date DESC);

ALTER TABLE ledger.balance_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.balance_snapshots FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS balance_snapshots_select ON ledger.balance_snapshots;
CREATE POLICY balance_snapshots_select ON ledger.balance_snapshots FOR SELECT
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id());
DROP POLICY IF EXISTS balance_snapshots_insert ON ledger.balance_snapshots;
CREATE POLICY balance_snapshots_insert ON ledger.balance_snapshots FOR INSERT
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- Snapshots are immutable once written: no UPDATE/DELETE policy is granted, so
-- FORCE RLS refuses both. History cannot be rewritten by the service role.
DROP POLICY IF EXISTS balance_snapshots_immutable ON ledger.balance_snapshots;
CREATE POLICY balance_snapshots_immutable ON ledger.balance_snapshots FOR UPDATE
    USING (false) WITH CHECK (false);
DROP POLICY IF EXISTS balance_snapshots_no_delete ON ledger.balance_snapshots;
CREATE POLICY balance_snapshots_no_delete ON ledger.balance_snapshots FOR DELETE
    USING (false);

-- The grant is authoritative, so it REVOKEs first.
--
-- A `GRANT` alone is silent about privileges granted earlier: re-running this
-- script over a database where UPDATE or DELETE had once been granted left them
-- in place, and a snapshot became rewritable while the file said it was not.
-- Revoking explicitly means the script's stated intent is the state that
-- results, however many times it is applied.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank8_ledger_service') THEN
        REVOKE ALL ON ledger.balance_snapshots FROM bank8_ledger_service;
        GRANT SELECT, INSERT ON ledger.balance_snapshots TO bank8_ledger_service;
    END IF;
END $$;

-- ── LEDG-1: the business date ─────────────────────────────────────────────
--
-- One row per environment: the date the bank is currently booked to. Backdated
-- postings are refused against it, and the EOD close advances it. Kept
-- separate from `balance_snapshots` because it is a single mutable cursor.
CREATE TABLE IF NOT EXISTS ledger.business_dates (
    env_id          UUID PRIMARY KEY,
    business_date   DATE NOT NULL,
    -- The processing group that last advanced it (NULL before the first close).
    advanced_by     UUID,
    advanced_at     TIMESTAMPTZ,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE ledger.business_dates ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.business_dates FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS business_dates_dml ON ledger.business_dates;
CREATE POLICY business_dates_dml ON ledger.business_dates
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank8_ledger_service') THEN
        GRANT SELECT, INSERT, UPDATE ON ledger.business_dates TO bank8_ledger_service;
    END IF;
END $$;

-- The bank's day, as SQL. A bank that has never closed is booked to today
-- (`CURRENT_DATE`); once a close has run, the cursor is the day everything is
-- booked to. `bank_now` carries the same offset to an instant: a hold placed
-- for seven days expires seven business days later, and a valuation observed
-- a day ago is stale after one business day has passed - not only after the
-- wall clock catches up.
--
-- Both read `business_dates` under the caller's tenant context, so RLS scopes
-- them to the current environment. A context-less read sees no cursor and
-- falls back to the wall clock: fail-safe, never a second truth.
CREATE OR REPLACE FUNCTION ledger.bank_today(p_env_id uuid) RETURNS date
LANGUAGE sql STABLE AS $fn$
    SELECT COALESCE(
        (SELECT business_date FROM ledger.business_dates WHERE env_id = p_env_id),
        CURRENT_DATE
    )
$fn$;

CREATE OR REPLACE FUNCTION ledger.bank_now(p_env_id uuid) RETURNS timestamptz
LANGUAGE sql STABLE AS $fn$
    SELECT now()
        + make_interval(days => COALESCE(
            (SELECT (business_date - CURRENT_DATE)::int
               FROM ledger.business_dates WHERE env_id = p_env_id),
            0))
$fn$;

-- ── Deposit holds ─────────────────────────────────────────────────────────
--
-- A hold reserves part of a balance without moving it. A card authorisation, a
-- pending cheque, a disputed transaction - each reduces what the customer can
-- spend while the money is still theirs and still in the account.
--
-- Two properties matter and are enforced here rather than in application code:
--
--   * a hold is `available = balance - SUM(active holds)`, so an account cannot
--     be spent twice. The partial index makes the "active" set cheap to sum.
--   * a released or expired hold never returns: `released_at` is set once and
--     the row becomes history, because a hold that could be re-activated would
--     let a settled authorisation be presented again.
--
-- Holds are deliberately NOT address-scoped. An address partitions a balance
-- (`DEFAULT` vs `ACCRUED`); a hold is against the account's spendable position,
-- which is the DEFAULT address only.

CREATE TABLE IF NOT EXISTS ledger.holds (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id          UUID NOT NULL,
    account_id      UUID NOT NULL REFERENCES ledger.accounts(id),
    denomination    TEXT NOT NULL,
    -- Money is NUMERIC(28,10) like every other position (CAP-5).
    amount          NUMERIC(28,10) NOT NULL CHECK (amount > 0),
    -- What the hold is for, and the caller's id for it. The pair is unique per
    -- account so a retried authorisation updates rather than stacks.
    reason          TEXT NOT NULL,
    external_ref    TEXT,
    -- An authorisation that is never captured expires. NULL means "no expiry".
    expires_at      TIMESTAMPTZ,
    released_at     TIMESTAMPTZ,
    release_reason  TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (account_id, reason, external_ref)
);

ALTER TABLE ledger.holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.holds FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS holds_dml ON ledger.holds;
CREATE POLICY holds_dml ON ledger.holds
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- The active set: released_at IS NULL and not yet expired.
CREATE INDEX IF NOT EXISTS idx_ledger_holds_active
    ON ledger.holds (env_id, account_id, denomination)
    WHERE released_at IS NULL;

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank8_ledger_service') THEN
        GRANT SELECT, INSERT, UPDATE ON ledger.holds TO bank8_ledger_service;
    END IF;
END $$;

-- ── Arranged facilities ──────────────────────────────────────────────────
--
-- The credit an account may reserve beyond its own balance. A collateral-
-- backed credit line lets its customer's card hold against the customer's
-- repayment account; that account holds no cash for the purchase, so a hold
-- backed only by `balance - SUM(active holds)` would refuse every purchase.
--
-- The facility is PUBLISHED by the credit engine (lending) and is the
-- certificate's headroom: the day's limit less what is drawn. The ledger
-- does not compute it and never guesses it; availability is
-- `balance + facility - SUM(active holds)`, floored at zero. A facility is
-- credit, not cash: the sweep and park reads never count it as a place to
-- take money from.
--
-- One row per (account, denomination): an account is the repayment account of
-- one line in that currency, and the latest published figure is the current
-- one. Zero is stored rather than deleted, so the last publisher and the time
-- are visible.
CREATE TABLE IF NOT EXISTS ledger.account_facilities (
    env_id          UUID NOT NULL,
    account_id      UUID NOT NULL REFERENCES ledger.accounts(id),
    denomination    TEXT NOT NULL,
    amount          NUMERIC(28,10) NOT NULL DEFAULT 0 CHECK (amount >= 0),
    -- Who published the figure (the credit engine's workload identity).
    source          TEXT NOT NULL,
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (env_id, account_id, denomination)
);

ALTER TABLE ledger.account_facilities ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.account_facilities FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS account_facilities_dml ON ledger.account_facilities;
CREATE POLICY account_facilities_dml ON ledger.account_facilities
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank8_ledger_service') THEN
        REVOKE ALL ON ledger.account_facilities FROM bank8_ledger_service;
        GRANT SELECT, INSERT, UPDATE ON ledger.account_facilities TO bank8_ledger_service;
    END IF;
END $$;

-- ── Term deposits (fixed + recurring) ─────────────────────────────────────
--
-- A savings account is open-ended; a term deposit is a commitment. The product
-- defines the term, the rate and what breaking it costs, and the schedule of
-- instalments for a recurring deposit.
--
-- The deposit is a ledger account like any other - money still moves by posting.
-- This table holds the *contract*: what was committed, for how long, on what
-- terms. Keeping it separate from the account means a deposit can be repriced
-- or broken without touching the balance model, and the account row stays a
-- position rather than a contract.

CREATE TABLE IF NOT EXISTS ledger.term_deposits (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id           UUID NOT NULL,
    account_id       UUID NOT NULL REFERENCES ledger.accounts(id),
    -- fixed_deposit | recurring_deposit
    kind             TEXT NOT NULL CHECK (kind IN ('fixed_deposit', 'recurring_deposit')),
    denomination     TEXT NOT NULL,
    -- Committed principal, or per-instalment amount for a recurring deposit.
    principal        NUMERIC(28,10) NOT NULL CHECK (principal > 0),
    term_months      INTEGER NOT NULL CHECK (term_months > 0),
    annual_rate      NUMERIC(12,8) NOT NULL DEFAULT 0 CHECK (annual_rate >= 0),
    -- Months between instalments; 0 or NULL for a fixed deposit.
    instalment_months INTEGER NOT NULL DEFAULT 0,
    start_date       DATE NOT NULL,
    maturity_date    DATE NOT NULL,
    -- none | days_of_interest | percent_of_interest | percent_of_principal
    penalty_kind     TEXT NOT NULL DEFAULT 'none'
        CHECK (penalty_kind IN ('none', 'days_of_interest', 'percent_of_interest', 'percent_of_principal')),
    penalty_value    NUMERIC(28,10) NOT NULL DEFAULT 0,
    -- open | matured | closed_early
    status           TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'matured', 'closed_early')),
    closed_at        TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- One open deposit per account: an account cannot be two contracts at once.
    CONSTRAINT term_deposit_maturity_after_start CHECK (maturity_date > start_date)
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_ledger_one_open_term_deposit
    ON ledger.term_deposits (account_id) WHERE status = 'open';
CREATE INDEX IF NOT EXISTS idx_ledger_term_deposits_maturing
    ON ledger.term_deposits (env_id, maturity_date) WHERE status = 'open';

ALTER TABLE ledger.term_deposits ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.term_deposits FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS term_deposits_dml ON ledger.term_deposits;
CREATE POLICY term_deposits_dml ON ledger.term_deposits
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank8_ledger_service') THEN
        GRANT SELECT, INSERT, UPDATE ON ledger.term_deposits TO bank8_ledger_service;
    END IF;
END $$;

-- ── Deferred fee income ───────────────────────────────────────────────────
--
-- A fee received before the service it pays for has been delivered. Booking it
-- to income on receipt would recognise revenue the bank has not earned, which
-- overstates the current period and understates every later one.
--
-- The `ledger.accounts` row is *Unearned Fee Income* (a liability); this table
-- is the schedule that releases it. `unearned` is the balance still owed as a
-- service, and the release rows sum to exactly `amount` so the liability always
-- clears to zero.

CREATE TABLE IF NOT EXISTS ledger.deferred_fees (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id           UUID NOT NULL,
    account_id       UUID NOT NULL REFERENCES ledger.accounts(id),
    denomination     TEXT NOT NULL,
    amount           NUMERIC(28,10) NOT NULL CHECK (amount > 0),
    term_months      INTEGER NOT NULL CHECK (term_months > 0),
    -- immediate | straight_line | effective_interest
    method           TEXT NOT NULL DEFAULT 'immediate'
        CHECK (method IN ('immediate', 'straight_line', 'effective_interest')),
    start_date       DATE NOT NULL,
    -- Periods already released. Updated by the COB run, guarded so a replay
    -- cannot advance it twice.
    periods_released INTEGER NOT NULL DEFAULT 0,
    released_amount  NUMERIC(28,10) NOT NULL DEFAULT 0,
    status           TEXT NOT NULL DEFAULT 'open'
        CHECK (status IN ('open', 'fully_released', 'cancelled')),
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ledger_deferred_fees_open
    ON ledger.deferred_fees (env_id, account_id) WHERE status = 'open';

ALTER TABLE ledger.deferred_fees ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.deferred_fees FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS deferred_fees_dml ON ledger.deferred_fees;
CREATE POLICY deferred_fees_dml ON ledger.deferred_fees
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- One release per (fee, period). This is what makes the run idempotent: a
-- replay collides rather than releasing the same period twice.
CREATE TABLE IF NOT EXISTS ledger.deferred_fee_releases (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id           UUID NOT NULL,
    deferred_fee_id  UUID NOT NULL REFERENCES ledger.deferred_fees(id),
    period_no        INTEGER NOT NULL CHECK (period_no > 0),
    amount           NUMERIC(28,10) NOT NULL CHECK (amount >= 0),
    released_on      DATE NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (deferred_fee_id, period_no)
);

ALTER TABLE ledger.deferred_fee_releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.deferred_fee_releases FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS deferred_fee_releases_dml ON ledger.deferred_fee_releases;
CREATE POLICY deferred_fee_releases_dml ON ledger.deferred_fee_releases
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- ── Withholding tax ───────────────────────────────────────────────────────
--
-- Tax the bank collects on a revenue authority's behalf. It is a liability -
-- *Tax Payable* - not income: the bank never owned it.
--
-- Recorded per payment so a remittance report can be produced by jurisdiction
-- and period, which is what the authority asks for.

CREATE TABLE IF NOT EXISTS ledger.tax_withholdings (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id           UUID NOT NULL,
    account_id       UUID NOT NULL REFERENCES ledger.accounts(id),
    denomination     TEXT NOT NULL,
    -- The base the tax was computed on, and the tax itself.
    taxable_base     NUMERIC(28,10) NOT NULL CHECK (taxable_base > 0),
    amount           NUMERIC(28,10) NOT NULL CHECK (amount > 0),
    rate             NUMERIC(12,8) NOT NULL CHECK (rate >= 0),
    jurisdiction     TEXT NOT NULL,
    -- The tax period the liability belongs to ('YYYY-MM').
    remittance_period TEXT NOT NULL,
    remitted_at      TIMESTAMPTZ,
    posting_id       UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- Idempotency spine: one withholding per account, jurisdiction and period.
    -- Keying on posting_id would never collide, because the row is written
    -- before the posting it refers to exists - a replay would then tax twice.
    UNIQUE (account_id, jurisdiction, remittance_period)
);

CREATE INDEX IF NOT EXISTS idx_ledger_tax_unremitted
    ON ledger.tax_withholdings (env_id, jurisdiction) WHERE remitted_at IS NULL;

ALTER TABLE ledger.tax_withholdings ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.tax_withholdings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tax_withholdings_dml ON ledger.tax_withholdings;
CREATE POLICY tax_withholdings_dml ON ledger.tax_withholdings
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank8_ledger_service') THEN
        GRANT SELECT, INSERT, UPDATE ON ledger.deferred_fees TO bank8_ledger_service;
        GRANT SELECT, INSERT ON ledger.deferred_fee_releases TO bank8_ledger_service;
        GRANT SELECT, INSERT, UPDATE ON ledger.tax_withholdings TO bank8_ledger_service;
    END IF;
END $$;

-- ── Equity holdings and profit distribution ───────────────────────────────
--
-- The ledger already represents equity as an account type, so the balance sheet
-- can carry it. What it could not express is WHO holds the equity and how a
-- declared distribution reaches them - which is the only part of a dividend
-- that is a ledger problem. Share issuance and transfers stay in the general
-- ledger (they are account movements); these tables record the entitlement and
-- the split.

CREATE TABLE IF NOT EXISTS ledger.equity_holdings (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id            UUID NOT NULL,
    -- The customer account that holds the shares and receives distributions.
    holder_account_id UUID NOT NULL REFERENCES ledger.accounts(id),
    -- ordinary | preference
    class             TEXT NOT NULL CHECK (class IN ('ordinary', 'preference')),
    -- Units held. A weight for distributions, not money: fractional units are
    -- permitted because the payout is money and the unit count is only a ratio.
    units             NUMERIC(28,10) NOT NULL CHECK (units > 0),
    status            TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'redeemed')),
    opened_on         DATE NOT NULL DEFAULT CURRENT_DATE,
    closed_on         DATE,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- One live holding per account per class: a second row would double-count
    -- the holder in every distribution.
    UNIQUE (env_id, holder_account_id, class)
);

CREATE INDEX IF NOT EXISTS idx_ledger_equity_holdings_active
    ON ledger.equity_holdings (env_id, class) WHERE status = 'active';

ALTER TABLE ledger.equity_holdings ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.equity_holdings FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS equity_holdings_dml ON ledger.equity_holdings;
CREATE POLICY equity_holdings_dml ON ledger.equity_holdings
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE TABLE IF NOT EXISTS ledger.equity_distributions (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id           UUID NOT NULL,
    denomination     TEXT NOT NULL,
    class            TEXT NOT NULL CHECK (class IN ('ordinary', 'preference')),
    -- The distribution period label, 'YYYY-MM' or 'YYYY-H1'. Part of the
    -- idempotency key: a bank declares one dividend per class per period, and a
    -- replay of the COB run must collide rather than declare a second one.
    period           TEXT NOT NULL,
    rate_per_unit    NUMERIC(28,10) NOT NULL CHECK (rate_per_unit >= 0),
    -- The declared amount. Every line must sum to this exactly; `allocate` uses
    -- largest-remainder so the parts can never drift from the whole.
    gross_amount     NUMERIC(28,10) NOT NULL CHECK (gross_amount > 0),
    tax_withheld     NUMERIC(28,10) NOT NULL DEFAULT 0 CHECK (tax_withheld >= 0),
    net_paid         NUMERIC(28,10) NOT NULL DEFAULT 0 CHECK (net_paid >= 0),
    jurisdiction     TEXT,
    status           TEXT NOT NULL DEFAULT 'declared'
        CHECK (status IN ('declared', 'paid', 'cancelled')),
    declared_on      DATE NOT NULL DEFAULT CURRENT_DATE,
    paid_on          DATE,
    posting_id       UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (env_id, class, period)
);

ALTER TABLE ledger.equity_distributions ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.equity_distributions FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS equity_distributions_dml ON ledger.equity_distributions;
CREATE POLICY equity_distributions_dml ON ledger.equity_distributions
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

CREATE TABLE IF NOT EXISTS ledger.equity_distribution_lines (
    id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    env_id            UUID NOT NULL,
    distribution_id   UUID NOT NULL REFERENCES ledger.equity_distributions(id),
    holder_account_id UUID NOT NULL REFERENCES ledger.accounts(id),
    units             NUMERIC(28,10) NOT NULL CHECK (units > 0),
    -- gross = net + tax_withheld, per holder. Enforced by the module; asserted
    -- by test. Not a CHECK constraint because the three columns are written
    -- together and a rounding edge in one must surface as a failure, not a
    -- schema rejection that hides which holder was wrong.
    gross             NUMERIC(28,10) NOT NULL CHECK (gross >= 0),
    tax_withheld      NUMERIC(28,10) NOT NULL DEFAULT 0 CHECK (tax_withheld >= 0),
    net               NUMERIC(28,10) NOT NULL CHECK (net >= 0),
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    -- One line per holder per distribution: the idempotency spine that makes a
    -- replayed allocation a no-op instead of a double payment.
    UNIQUE (distribution_id, holder_account_id)
);

ALTER TABLE ledger.equity_distribution_lines ENABLE ROW LEVEL SECURITY;
ALTER TABLE ledger.equity_distribution_lines FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS equity_distribution_lines_dml ON ledger.equity_distribution_lines;
CREATE POLICY equity_distribution_lines_dml ON ledger.equity_distribution_lines
    USING (sentin8_context_initialized() AND env_id = sentin8_current_env_id())
    WITH CHECK (sentin8_context_initialized() AND env_id = sentin8_current_env_id());

-- Entitlement is share-DAYS held within the declared period, so a distribution
-- needs a real date window, not just a 'YYYY-MM' label: a bank may declare a
-- month, a half-year or a 45-day period. Added additively because
-- `CREATE TABLE IF NOT EXISTS` above does not alter an existing table - the
-- columns would otherwise silently fail to appear on an already-provisioned
-- database, which is how a feature ships "working" and writes nothing.
ALTER TABLE ledger.equity_distributions
    ADD COLUMN IF NOT EXISTS period_start DATE,
    ADD COLUMN IF NOT EXISTS period_end   DATE;
-- Defaulted so an existing row stays valid; the module always sets real bounds.
UPDATE ledger.equity_distributions
   SET period_start = COALESCE(period_start, date_trunc('month', declared_on)::date),
       period_end   = COALESCE(period_end, (date_trunc('month', declared_on) + INTERVAL '1 month' - INTERVAL '1 day')::date)
 WHERE period_start IS NULL OR period_end IS NULL;
ALTER TABLE ledger.equity_distributions ALTER COLUMN period_start SET NOT NULL;
ALTER TABLE ledger.equity_distributions ALTER COLUMN period_end   SET NOT NULL;
-- The denominator of the split, stored so a paid distribution can be
-- re-explained later without rerunning against a register that has changed.
ALTER TABLE ledger.equity_distributions
    ADD COLUMN IF NOT EXISTS total_share_days NUMERIC(28,10) NOT NULL DEFAULT 0;

-- units x days held inside the period: the weight this holder carried, and the
-- justification for the amount. Stored for the same reason.
ALTER TABLE ledger.equity_distribution_lines
    ADD COLUMN IF NOT EXISTS share_days NUMERIC(30,10) NOT NULL DEFAULT 0;
-- A holder can legitimately hold zero units in a period (bought after the end);
-- the row still records why they received nothing.
ALTER TABLE ledger.equity_distribution_lines
    DROP CONSTRAINT IF EXISTS equity_distribution_lines_units_check;
ALTER TABLE ledger.equity_distribution_lines
    ADD CONSTRAINT equity_distribution_lines_units_check CHECK (units >= 0);
-- Drop first, like the constraint above: this file is re-applied on every
-- enrolment, and a plain ADD fails on the second run because the constraint
-- from the first run is still there.
ALTER TABLE ledger.equity_distribution_lines
    DROP CONSTRAINT IF EXISTS equity_distribution_lines_share_days_check;
ALTER TABLE ledger.equity_distribution_lines
    ADD CONSTRAINT equity_distribution_lines_share_days_check CHECK (share_days >= 0);

-- The grant is authoritative: REVOKE first, so re-applying over a database where
-- broader privileges had once been granted results in the state this file
-- describes rather than preserving the older, wider grant.
DO $$
BEGIN
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'bank8_ledger_service') THEN
        REVOKE ALL ON ledger.equity_holdings FROM bank8_ledger_service;
        REVOKE ALL ON ledger.equity_distributions FROM bank8_ledger_service;
        REVOKE ALL ON ledger.equity_distribution_lines FROM bank8_ledger_service;
        -- Holdings are configuration and may be redeemed; a distribution is
        -- declared once and its lines are immutable history.
        GRANT SELECT, INSERT, UPDATE ON ledger.equity_holdings TO bank8_ledger_service;
        GRANT SELECT, INSERT, UPDATE ON ledger.equity_distributions TO bank8_ledger_service;
        GRANT SELECT, INSERT ON ledger.equity_distribution_lines TO bank8_ledger_service;
    END IF;
END $$;
