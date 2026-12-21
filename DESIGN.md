# Bank8:Ledger - Detailed Design Document

## 1. Scope & Context

Bank8:Ledger owns: the ledger domain schema in the bank8 vertical
database (44 domain tables in the `bank8` schema + the service leaf
schema `ledger` for the outbox and audit journal), the account /
product / posting / balance / schedule / hold REST API, the
product module validation library, the scheduled-posting engine, the
internal proxy-back handlers for Cron and Func, and the
`bank8:ledger:*` event family (30 event types).

It does NOT own: scheduling (Sentin8:Cron), tenant-authored executable
hooks (Sentin8:Func), workflow orchestration (Sentin8:Flow), analytics
telemetry (it only emits to Sentin8:Stat), or customer identity
(Sentin8:Auth is the identity provider; `customers` is a banking
record, optionally linked via `sentin8_auth_user_id`).

```mermaid
graph TD
    subgraph platform["Sentin8 platform (ops env, sys org)"]
        AUTH["Sentin8:Auth"]
        BUS["Sentin8:Bus"]
        CRON["Sentin8:Cron"]
        FUNC["Sentin8:Func"]
        STAT["Sentin8:Stat"]
        SYS["Sentin8:Sys"]
    end
    subgraph vertical["bank8 vertical"]
        LEDGER["Bank8:Ledger"]
        PAY["Bank8:Payments"]
        FDX["OpenFin8"]
        PG[("bank8 database")]
    end
    subgraph clients
        BFF["Sentin8:BFF<br/>/proxy/ledger/*"]
        APPS["ebank · eteller · admin apps"]
    end
    APPS --> BFF -->|"user tokens"| LEDGER
    LEDGER <-->|"verify tokens / certificate identity (CERTFREE-4V)"| AUTH
    LEDGER -->|"ledger.outbox → relay → POST /v1/produce"| BUS
    BUS -->|"sys family: sentin8:sys:service:updated"| LEDGER
    CRON -->|"M2M / POST /v1/internal/schedules/run"| LEDGER
    FUNC -->|"M2M / POST /v1/internal/func-host"| LEDGER
    LEDGER -->|"M2M / metric ingest"| STAT
    PAY -->|"posting callbacks (consumer)"| BUS
    FDX -->|"account reads via public API"| LEDGER
    LEDGER <-->|"schema ledger: ledger_* + producer tables"| PG
```

## 2. Runtime Architecture

Boot is shell-owned (`sentin8::shell`): pool, policy engine load
(fail-closed), outbox relay (step 8b), audit-journal pusher (step 8c),
TLS. `build_state` then adds the ledger's own wiring:

```mermaid
graph TD
    subgraph shell["sentin8-shell boot"]
        POOL["capped PgPool"]
        ENG["Shield engine<br/>boot_full"]
        RELAY["outbox relay<br/>ledger_outbox_changed"]
        JP["journal pusher<br/>ledger-audit M2M"]
    end
    subgraph state["build_state"]
        CFG["LedgerConfig<br/>+ m2m_source"]
        BUSC["BusClient<br/>build_with_dcr ledger"]
        AS["AppState<br/>(cfg, pool, engine, bus, admin)"]
    end
    subgraph tasks["service-spawned tasks"]
        EVCON["event_consumer<br/>sys family SSE"]
    end
    POOL --> AS
    ENG --> AS
    BUSC --> AS
    EVCON --> BUSC
```

**Request lifecycle - synchronous posting** (the canonical family; every
other handler is a subset - auth verify, tenant resolve, policy gate,
context, execute, emit):

```mermaid
sequenceDiagram
    participant C as Client (BFF /proxy/ledger/v1/postings)
    participant L as Bank8:Ledger
    participant P as Shield engine (step 5)
    participant DB as PostgreSQL (bank8)
    participant R as outbox relay
    participant B as Sentin8:Bus
    C->>L: POST /v1/postings (bearer user token)
    L->>L: verify token (issuer/JWKS/expiry/type)
    L->>L: resolve env (token claims / X-Sentin8-Env-Id)
    L->>P: EvalTarget bank8:ledger:postings:write
    P-->>L: ALLOW (live-resolved roles)
    L->>DB: BEGIN + set_tenant_context(env)
    L->>DB: idempotency ON CONFLICT check
    L->>DB: check_double_entry + module validation
    alt validation fails
        L-->>C: 422 (no rows written)
    end
    L->>DB: postings + instructions + balances + transactions
    L->>DB: audit_events (errors propagate)
    L->>DB: ledger.outbox insert (errors propagate)
    L->>DB: COMMIT
    L-->>C: 200 posting response + balances
    R->>DB: drain unrelayed outbox row
    R->>B: POST /v1/produce (M2M, idempotency_key = row id)
    B-->>R: 2xx → mark relayed
    Note over R,B: Bus outage → row stays, relay retries (≤10 attempts)
```

## 3. Data Model

44 domain tables in the service's own schema `ledger`
(schema-per-service), all `env_id`-scoped + FORCE-RLS; the same schema
carries the producer tables (`ledger.outbox`, `ledger.audit_journal`).

```mermaid
erDiagram
    customers ||--o{ accounts : "holds"
    products ||--o{ accounts : "typed by"
    accounts ||--o{ balances : "has"
    accounts ||--o{ transactions : "moves"
    postings ||--o{ posting_instructions : "contains"
    postings ||--o{ transactions : "produces"
    accounts ||--o{ statements : "receives"
    schedules ||--o{ jobs : "generates"
    calendars ||--o{ calendar_events : "defines"
    calendars ||--o{ calendar_periods : "defines"
    products ||--o{ product_versions : "versions"
    flags }o--|| flag_definitions : "instantiates"
    flags }o--|| accounts : "applies to"
    restriction_sets }o--|| restriction_definitions : "instantiates"
    restriction_sets }o--|| accounts : "applies to"
    parameters ||--o{ parameter_values : "resolves"
    parameter_values }o--o{ parameter_value_hierarchy_nodes : "hierarchy"
    plans ||--o{ plan_assocs : "associates"
    plans ||--o{ plan_migrations : "migrates"
    accounts ||--o{ account_flags : "flagged"
    accounts ||--o{ account_attributes : "attributed"
    accounts ||--o{ payment_devices : "pays via"
    adjustments }o--|| accounts : "corrects"
    postings ||--o{ journal_events : "journaled"
    supervisor_contracts }o--o{ accounts : "supervises"
    accounts ||--o{ account_migrations : "migrates"
    accounts ||--o{ account_update_batches : "batched"
    processing_groups ||--o{ accounts : "groups"
    accounts ||--o{ account_schedule_tags : "tagged"
    schedule_tags ||--o{ schedule_tag_assocs : "associates"
    ledger.outbox ||..|| ledger.audit_journal : "producer tables (same schema)"
```

Complete table inventory with purpose and visibility:

| Table | Purpose | RLS tier |
|---|---|---|
| `accounts` | Customer + internal accounts (`account_type`, `product_id`, nullable `customer_id` for internal) | holder-scoped |
| `products` / `product_versions` / `product_versions_ext` | Product library: type, parameters JSONB, modules list | env |
| `postings` / `posting_instructions` | Posting batches + instructions (`status`, `idempotency_key`, batch_id) | env |
| `balances` | Per (account, denomination, address, phase) amounts - UPSERT target | env |
| `transactions` | Per-account movement records (posting_id, direction) | env |
| `statements` | Generated statement metadata (payload in Storage) | env |
| `schedules` / `jobs` / `dlq` | Scheduled-posting engine + job log + local dead-letter | env |
| `customers` | Banking customer records (`sentin8_auth_user_id` nullable) | env |
| `holds` | Reserving balance without moving it - a card authorisation, a pending cheque, a dispute. `available = balance + facility - SUM(active holds)` (the facility is the arranged credit published per account and denomination, `account_facilities`) with the active set enforced by a partial index; a release is final history with a mandatory reason; `(account_id, reason, external_ref)` idempotency makes a retried authorisation update rather than stack. Holder-scoped: a customer sees only their own accounts' holds | FORCE |
| `account_facilities` | The arranged facility published against an account: the credit a hold may reserve beyond the account's own balance, one row per (account, denomination). The credit engine publishes its line's headroom (`limit - drawn`) on the customer's repayment account; the ledger stores and reports it and never computes it. Credit, not cash: the sweep and park reads never count it | FORCE |
| `flag_definitions` / `flags` / `account_flags` | Flag library + instances + account bindings | holder (flags) |
| `restriction_definitions` / `restriction_sets` | Restriction library + instances | holder (sets) |
| `parameters` / `parameter_values` / `parameter_value_hierarchy_nodes` / `global_parameters` | Parameter library + resolution hierarchy (global → product → account) | env |
| `calendars` / `calendar_events` / `calendar_periods` / `bookkeeping_dates` | Calendar model for value/booking dates | env |
| `plans` / `plan_assocs` / `plan_migrations` | Product plan assignment + migration batches | env |
| `processing_groups` | Account grouping for batch processing control (pause/resume) | env |
| `schedule_tags` / `schedule_tag_assocs` / `account_schedule_tags` / `account_schedule_assocs` | Schedule tagging for routing/selection | env |
| `journal_events` | Replayable domain journal (checksum chain) | env |
| `adjustments` | Post-posting corrections (reason, amount) | env |
| `supervisor_contracts` | Cross-account supervision contracts (Func module refs) | env |
| `payment_devices` / `account_attributes` | Account extras: device registry + KV attributes | env |
| `ledger_internal_accounts` (via accounts) | Seeded counterparty accounts (cash/cheque/liquidity/clearing/suspense per denomination) | env |
| `account_migrations` / `account_update_batches` | Bulk migration/update staging + bulk-retry | env |
| `audit_events` | Domain audit trail (actor, action, target) | env |
| `ledger.outbox` / `ledger.audit_journal` | Producer tables (relay/pusher drained) | FORCE |
| `deferred_fees` / `deferred_fee_releases` | Fee income received before delivery: the fee, its recognition method and term, and one immutable row per recognised period | FORCE |
| `tax_withholdings` | Tax deducted from interest paid, held as a liability until remitted - one row per account, jurisdiction and tax period | FORCE |
| `equity_holdings` | Who holds which class, how many units, and from when (`opened_on` / `closed_on`) - the span is what entitlement is measured over. One live row per (account, class) | FORCE |
| `equity_distributions` | One declared distribution per (class, period): explicit `period_start`/`period_end`, rate per unit, declared gross, tax withheld, net paid | FORCE |
| `equity_distribution_lines` | One immutable row per holder per distribution: the share-days credited, the exact split, before and after tax | FORCE |

**Posting lifecycle**:

```mermaid
stateDiagram-v2
    [*] --> accepted : POST /v1/postings (ON CONFLICT → original)
    accepted --> completed : all instructions applied
    accepted --> rejected : validation failure (no rows)
    accepted --> failed : instruction error
    completed --> reversed : adjustment/reversal posting
    rejected --> [*]
    failed --> [*]
    completed --> [*]
```

**Instruction (async) lifecycle**: `pending → processing → completed |
failed | cancelled` - terminal states immutable (guarded updates).

**Fee recognition and tax (deferred income, withholding)**:

Two postings that look like fees are deliberately *not* booked as income at the
moment cash moves, and both are driven by the same COB dispatch as every other
schedule.

```mermaid
flowchart LR
    A[fee charged] -->|cash received| B[(Unearned Fee Income<br/>liability)]
    B -->|deferred_fee_release<br/>once per period| C[(Fee income)]
    D[interest paid to customer] -->|withholding_tax| E[(Tax Payable<br/>liability)]
    E -->|remittance| F[revenue authority]
```

*Recognition rules*:

- The fee amount, term and method are product data (`Recognition::{Immediate,
  StraightLine, EffectiveInterest}`). `Immediate` reproduces the previous
  behaviour exactly, so no existing product changes when it is not configured.
- `release_for_period` makes the **final** period absorb the rounding residual.
  Straight-line division alone can leave a cent on the liability forever; the
  residual makes the releases sum exactly to the fee, so the liability always
  clears. `remaining_before` uses a residual-free variant internally so that
  asking "how much is left" cannot recurse.
- The idempotency spine is the database, not the worker:
  `UNIQUE (deferred_fee_id, period_no)`. `ON CONFLICT DO NOTHING` returns
  `rows_affected() == 0` on a replay, and `periods_released` is advanced by a
  guarded `UPDATE ... WHERE periods_released = $2 - 1`.
- The release posting is `TRANSFER_OUT` from the unearned liability to fee
  income: no cash is created, because the cash arrived when the fee was charged.

*Withholding rules*:

- Tax is due when the customer is **paid**, so the base is the sum of settled
  `INTEREST_APPLICATION` postings credited to the account in the current tax
  period - read from the ledger rather than recomputed, since the ledger is the
  record of what was actually paid. (Reading `DEPOSIT` here would tax the
  customer's own deposits.)
- The row is written **before** the posting exists, so the key cannot contain
  `posting_id`: a NULL-bearing unique key never collides, and a replay would tax
  twice. The key is `(account_id, jurisdiction, remittance_period)`, with
  `remittance_period` NOT NULL because it is part of that key.
- Both counterparty accounts are resolved through `CounterpartyKind`, which pairs
  every internal account with its `SEED_ACCOUNTS` key. A variant with no seeded
  account would resolve to `None` and the feature would silently do nothing, so
  the pairing is asserted by test.

**Equity distribution (optional product module)**

Equity is already a balance-sheet account type, so the ledger can represent
capital. The gap this closes is the link from a declared distribution to the
holders entitled to it, and the arithmetic of that split.

```mermaid
flowchart TD
    A[("equity_holdings<br/>per class, active")] -->|sum units| B["gross = rate_per_unit x units"]
    B --> C{"claim declaration<br/>UNIQUE env,class,period"}
    C -->|inserted| D["allocate - largest remainder"]
    C -->|collided| X["already declared: stop"]
    D --> E["per holder: gross = net + tax"]
    E --> F["post: Dr Retained Earnings / Cr holder"]
    E --> G["post: Dr holder / Cr Tax Payable"]
```

*Entitlement is share-days within the period, not a snapshot.* The weight a
holder carries into the split is `units x days held`, where the span is clipped
into the declared period: from the later of the holding's `opened_on` and
`period_start`, to the earlier of `closed_on` and `period_end`. A holder present
for 1 day of a 90-day period is entitled to 1/90; a holder who bought the day
before the record date earns that day only. Paying an end-of-period snapshot
pays the recent buyer as if they had held from the start - the common error, and
the one the reference implementation is careful to avoid.

*Documented limitation.* Until a per-purchase equity transaction ledger exists, a
mid-period top-up is weighted from the holding's `opened_on`, so the holder is
under-entitled for the units added later. It is conservative - it never
over-pays - and it is stated rather than hidden.

*Why largest remainder, not per-holder rounding.* A declared amount is a fixed
sum. Three equal holders of 100.00 are each owed 33.333, which rounds to 33.33
three times - 99.99 distributed, a cent stranded on the liability every period,
and the declaration never fully discharged. Rounding up instead pays 100.02:
more than was declared. `crate::equity::allocate` floors every share, then
distributes the leftover currency units to the largest fractional parts, so the
parts sum to the whole exactly. The tie-break is the account id, so a rerun over
the same register allocates identically.

*Why the reference implementation's arithmetic is not copied.* Apache Fineract
computes `amountPerShareDay = amount.doubleValue() / numberOfShareDays` and
multiplies per account. That is a `double` holding money, which bank8 forbids
(invariant 10), and it does not guarantee the per-account amounts sum to the
declared `amount` - the stranded-cent problem reappears through the floating
division. We adopt its entitlement basis (share-days) and reject its arithmetic.

*Why a true floor and not `round_dp`.* `round_dp` is half-up and can round a
share UP; clamping that with `.min(exact)` returns the unrounded value and leaves
a holder with more decimal places than the currency has. The allocation uses
`RoundingStrategy::ToZero`, the only operation that guarantees `floored <= exact`
at exactly the scale. The leftover is quantised before it is handed out and the
loop is bounded, because this runs inside COB: a caller passing more precision
than the scale must not hang the run.

*Why the declaration is claimed by an INSERT.* The scheduled-work loop visits
every customer account in scope, so a whole-environment run reaches this branch
hundreds of times. A dividend is declared once per class per period, not once per
account, so correctness cannot depend on which account the loop reached first.
The declaration is claimed under `UNIQUE (env_id, class, period)`: the first
caller inserts and proceeds, every later one collides and returns. That makes the
branch safe under a Cron retry, a concurrent run and a manual replay with no
coordination in the worker.

*Why a distribution is not an expense.* Payout debits Retained Earnings: profit
leaving equity. Booking it to expense would understate equity and overstate cost
in the same period the profit is distributed.

*Out of scope.* Share issuance, transfer and redemption. Those are ordinary
account movements in the general ledger; the register reads holdings, it does not
create them.

## 4. API Surface

All utoipa-declared endpoints, grouped by family with their
authorization gates (Shield step-5 targets; every handler also
`WHERE env_id` + RLS):

| Family | Endpoints | Gate |
|---|---|---|
| Accounts | `GET/POST /v1/accounts`, `GET /v1/accounts/{id}`, `POST /v1/accounts/{id}/owner-match` (M2M only; returns whether the customer account belongs to the supplied auth user, never the owner's identity), `…/balances`, `…/transactions`, `…/statements`, `…/schedules`, `…/attributes`, `…/devices`, `…/schedule-tags`, `…/effective-rate`, `…/funding-places` (the customer's own places that could fund this account, ranked by the order the caller asks for) | `bank8:ledger:accounts:read` / `:write` |
| Holds | `POST /v1/holds`, `GET /v1/holds/{id}`, `DELETE /v1/holds/{id}` (release), `GET /v1/accounts/{id}/holds`, `GET /v1/accounts/{id}/availability`, `GET /v1/accounts/{id}/facility`, `PUT /v1/accounts/{id}/facility` | `bank8:ledger:holds:read` / `:write`, `bank8:ledger:facility:write` |
| Products | `GET/POST /v1/products`, `GET /v1/products/{id}`, `POST …/{id}/activate`, `…/{id}/versions` | `bank8:ledger:products:read` / `:write` / `:publish` |
| Postings | `POST /v1/postings`, `POST /v1/postings/async`, `GET /v1/postings/{id}`, `GET …/instructions`, `GET /v1/post-posting-failures`, `POST …/{id}/republish` | `bank8:ledger:postings:read` / `:write` / `:dry_run` |
| Balances v2 | `GET /v2/balances/live`, `/v2/balances/end`, `/v2/balances/series` | `bank8:ledger:balances:read` |
| Schedules | `GET/POST /v1/schedules`, `GET /v1/schedules/{id}`, `/v1/schedule-tags`, `…/{id}/assocs`, `/v1/account-schedule-tags` | `bank8:ledger:schedules:read` / `:write` |
| Jobs/DLQ | `GET /v1/jobs`, `…/{id}`, `POST …/{id}/retry`, `…:batchRepublish`, `GET /v1/dlq`, `POST /v1/dlq/{id}/republish` | `bank8:ledger:jobs:read` / `:admin`, `dlq:read` / `:republish` |
| Calendars | `GET/POST /v1/calendars`, `…/{id}/events`, `…/{id}/periods`, `/v1/calendar/bookkeeping-date/{date}` | `bank8:ledger:schedules:*` |
| Parameters | `/v1/parameters`, `/v1/parameter-values`, `…:viewEffective`, `/v1/parameter-value-hierarchy-nodes`, `/v1/derived-parameter-values`, `/v1/global-parameters` + `/{id}` | `bank8:ledger:parameters:*` |
| Flags | `/v1/flag-definitions`, `/v1/flags` | `bank8:ledger:flags:*` |
| Restrictions | `/v1/restriction-definitions`, `/v1/restriction-sets` | `bank8:ledger:restrictions:*` |
| Plans | `/v1/plans`, `…/{id}`, `…/{id}/migrations`, `/v1/account-plan-assocs` | `bank8:ledger:plans:read` / `:write` |
| Contracts | `/v1/contract-modules`, `/v1/contract-events`, `/v1/contracts/simulate`, `/v1/supervisor-contracts` + `/{id}` | `bank8:ledger:contracts:simulate` |
| Customers | `GET/POST /v1/customers`, `GET …/{id}`, `POST …/{id}/link-auth`, `POST …/{id}/update` | `bank8:ledger:customers:write` |
| Adjustments | `GET/POST /v1/adjustments`, `GET …/{id}`, `POST /v1/adjustments/bulk-retry` | `bank8:ledger:audit:read` family |
| Internal accounts | `GET/POST /v1/internal-accounts`, `GET …/{id}` | staff-realm surface |
| Journal | `GET /v1/journal-events`, `…/{id}`, `POST …/{id}/replay` | `bank8:ledger:journal:read` / `:replay` |
| Processing | `GET/POST /v1/processing-groups`, `POST …/{id}/pause`, `…/{id}/resume` | `bank8:ledger:processing:*` |
| Bulk ops | `/v1/account-migrations`, `/v1/account-update-batches`, `POST …/{id}/bulk-retry` | `bank8:ledger:accounts:write` |
| Ops/audit | `GET /v1/audit`, `/v1/audit/action-logs`, `GET /v1/streams` | `bank8:ledger:audit:read` |
| Health | `GET /v1/health` | none |

`POST /v1/accounts/{id}/owner-match` is for trusted workloads that
must verify a customer's account before acting for them. The request
contains exactly one of `customer_id` (the ledger customer-row id for
M2M origination) or `auth_user_id` (resolved by the ledger through its
own customer row for a signed-in user). The ledger compares that identity
to the account owner inside the ledger schema. It returns the match
boolean plus account type, product type, status and denomination, never
the owner's identity. A missing, inactive, or differently owned
account returns `matches: false`; an internal account is never a
customer match.
Customer tokens cannot call this route, because a customer must not ask
the ledger to test arbitrary identities against accounts. Internal
settlement accounts are read through `GET /v1/internal-accounts/{id}`.
The account
RLS policy also admits an M2M account reader only when its live context
contains `bank8:ledger:accounts:read`, and always constrains it to the
resolved environment.

**Holds, and the arranged facility a hold may reserve.** A hold reserves
part of a balance without moving it. Availability is `balance + facility -
SUM(active holds)`, floored at zero. The facility is an arranged credit line
published against the account by the credit engine: a collateral-backed card
holds against the customer's repayment account, which holds no cash for a
purchase, so the day's headroom (`limit - drawn`) is what the hold may
reserve beyond the balance. The ledger stores and reports the facility
(`PUT/GET /v1/accounts/{id}/facility`, scope `bank8:ledger:facility:write`
for the write) and never computes it; a hold within the balance still needs
no facility. The facility is credit, not cash: the funding-place and park
reads count the balance less holds only, so a repayment sweep can never draw
against a credit line. Expiry is measured on the bank's clock
(`ledger.bank_now`), so a hold placed for seven days expires seven business
days later - a day the bank has advanced releases the holds that day's clock
has passed.

**The business date is the bank's day.** `business_dates` holds one row per
environment: the date the bank is booked to. A bank that has never closed is
booked to today. Every posting instruction and transaction carries the
business date it was booked on, and a posting whose value date falls before
the bank's day is refused (422) - a closed day is history, not a booking
target. The EOD close (`POST /v1/eod/close`, scope
`bank8:ledger:schedules:write`) snapshots every balance for the date and
advances the cursor one day; closing the same date twice writes no new
snapshots and never skips a day. `GET /v1/business-date` answers the day and
the matching bank instant (`ledger.bank_now`), so a caller's staleness window
or expiry in days follows the bank's calendar. A statement slices by the
business date, never by a wall-clock timestamp.

**A deposit's rate is the ledger's to answer for.** A deposit product
carries its rate as data - a flat `interest_rate`, or a `rate_tiers`
ladder by balance (`[{min_balance, rate}]`) - and `deposit-interest-accrual`
applies the tier the balance sits in, daily. That rate is the one number
every consumer of a rate must see: the rate a customer is paid and the rate
another service chooses by are the same figure, and neither is a copy.

The ledger serves it as a READING, not as a document for a consumer to
interpret. An effective-rate answer names the account, the annual rate the
accrual would apply to its balance right now, and the time that rate was
last confirmed. A consumer must not read `rate_tiers` out of a product's
`parameters` and re-implement the tiering: the ladder is the ledger's
rule and re-implementing it in a second service is how two services come
to disagree about what a customer is owed.

The observed time is the freshness contract. A product's rate is
confirmed when the rate itself changes, and only then: the product carries
a rate-confirmed time that is written when a rate-bearing parameter
(`interest_rate` or `rate_tiers`) is set to a value different from the one
it replaces, and by nothing else. Renaming a product, or editing an
unrelated parameter, does not confirm a rate, so an old rate cannot look
freshly confirmed because someone corrected a typo. A product that has
never carried a rate has no confirmed time, and a reading with no
confirmed time is not fresh for any window. Whether a rate that is
confirmed and then left alone for a year is still trustworthy is the
consumer's decision against its own staleness window; the ledger reports
the time and never decides for it. A product with no rate module answers
with no rate, and an answer with no rate is not a rate of zero.

**Funding places.** A spending account can be short of a purchase, and the
customer's own money elsewhere is the natural source. `GET
/v1/accounts/{id}/funding-places` answers the customer's own active
customer accounts that could fund this account, each with what it can
give now (balance less active holds, floored at zero), its effective
deposit rate and when that rate was last confirmed. The arithmetic lives
in `funding_places` as pure functions (`eligibility`, `rank`, `plan`), so
a product's funding rule is a function call and not an I/O path.

The rules:

1. **The order is the caller's, never the ledger's.** The caller asks for
   `least_yield_first` or `most_yield_first`; the ledger applies the one it
   is given and never picks a policy of its own. A caller that asks for no
   order gets the places unranked. An unknown order word is refused (422),
   never silently one of the two.
2. **Not every account is a source.** The account being funded, an account
   in another denomination, an account with nothing available, a term
   deposit (it cannot be withdrawn at a moment's notice) and an account
   whose rate was never confirmed or is older than `max_rate_age_hours`
   are left out. An unknown rate is not a cheap rate.
3. **The plan takes only what covers the shortfall.** With `?shortfall=`
   the answer also carries the legs that cover it: each place gives at
   most what it holds, and the plan stops once the shortfall is covered. A
   plan whose total is below the shortfall means the places cannot cover
   it - the caller decides what to do, never this route.
4. **Holder-scoped like every account read.** A customer sees only their
   own places; a service caller names the customer through the account and
   never learns another customer's accounts.

**Money moves by yield: the two directions.** The same eligibility and the
same rate rule drive both directions of one rule:

- **A repayment is taken from where the money earns the least** (the lending
  sweep, `least_yield_first`): the best-yielding money stays invested.
- **Idle money is parked where it earns the most** (`most_yield_first`): a
  spending account is kept near zero, and anything above the customer's buffer
  is moved to the best-yielding place the customer owns.

`GET /v1/accounts/{id}/funding-places` answers the places in the caller's
order; `GET /v1/accounts/{id}/park-plan?keep=` answers WHERE idle money would
be parked and HOW MUCH is idle (the excess over `keep`), best yield first;
`POST /v1/accounts/{id}/park?keep=` makes that move. The park move is one
`WITHDRAWAL` leg posted through the ordinary posting engine, so idempotency,
double-entry and the account modules all apply - the park is a posting like
any other, and the caller holds `bank8:ledger:postings:write`.

The buffer (`keep`) is the caller's choice, never the ledger's: the ledger
answers the arithmetic and the rates. A place that earns nothing (rate
unknown or stale) is not a good rate and is left out, exactly as it is not a
cheap rate for a top-up. A locked deposit is never a parking place for the
same reason it is never a repayment source.

Internal (proxy-back, M2M bearer + env cross-check):

| Endpoint | Caller | Contract |
|---|---|---|
| `POST /v1/internal/schedules/run` | Sentin8:Cron | due-schedule batch generation |
| `POST /v1/internal/func-host` | Sentin8:Func | tenant hook execution (module ids from schedule contracts) |

Admin/SDUI: `/v1/admin/ui/{page}` + `/v1/admin/{resource}` POST aliases
- 19 pages (overview, accounts, postings, products, schedules, dlq,
reconcile, balances, parameters, restrictions, flags, customers,
statements, settings, policy-sets, policy-decisions, relations,
attributes) - `bank8:ledger:admin` scoped.

**Complete event catalog** (family `ledger`, DBX producer path):

| Event type | Trigger | Payload |
|---|---|---|
| `bank8:ledger:posting:created` | sync posting batch / replay / schedule run | `{posting_id, batch_id, replay?, schedule_type?}` |
| `bank8:ledger:posting:async:request` | async posting enqueue (REST produce) | `{posting_id}` |
| `bank8:ledger:posting:republished` | DLQ republish | `{posting_id, original_error}` |
| `bank8:ledger:account:created` / `:updated` | account create/update | `{account_id, product_id, customer_id?}` / `{account_id, fields_changed[]}` |
| `bank8:ledger:product:created` / `:updated` / `:activated` | product lifecycle | `{product_id, product_type}` / `{env_id}` |
| `bank8:ledger:productversion:created` | version create | `{product_id, version_id}` |
| `bank8:ledger:customer:created` / `:updated` / `:authlinked` | customer lifecycle + Auth link | `{customer_id, display_name}` / `{sentin8_auth_user_id}` |
| `bank8:ledger:adjustment:created` | adjustment create | `{adjustment_id, account_id, reason}` |
| `bank8:ledger:schedule:created` | schedule create | `{schedule_id, account_id?}` |
| `bank8:ledger:job:retried` / `:batchrepublished` | job ops | `{job_id}` / `{job_ids[]}` |
| `bank8:ledger:flagdefinition:created` / `flag:created` | flag library | `{flag_definition_id}` / `{flag_id, account_id}` |
| `bank8:ledger:restrictiondefinition:created` / `restrictionset:created` | restriction library | `{restriction_definition_id}` / `{restriction_set_id, account_id}` |
| `bank8:ledger:parameter:created` / `parametervalue:created` / `hierarchynode:created` | parameter library | `{parameter_id}` / `{parameter_id, value_id}` / `{node_id}` |
| `bank8:ledger:calendar:created` / `calendarevent:created` / `bookkeepingdate:updated` | calendar model | `{calendar_id}` / `{event_id, event_type}` / `{date}` |
| `bank8:ledger:plan:created` / `planmigration:created` | plan lifecycle | `{plan_id}` / `{plan_id, migration_id}` |
| `bank8:ledger:processinggroup:updated` | group pause/resume | `{group_id, fields_changed[]}` |
| `bank8:ledger:internalaccount:created` / `paymentdevice:created` / `supervisorcontract:created` | internal/extras/contracts | `{account_id}` / `{device_id}` / `{contract_id}` |
| `bank8:ledger:scheduletag:created` | tag create | `{tag_id}` |
| `bank8:ledger:hold:placed` / `:released` | hold placement / release | `{hold_id, account_id, denomination, amount, reason}` / `{hold_id, account_id, amount, release_reason}` |

```mermaid
sequenceDiagram
    participant H as handler (domain tx)
    participant O as ledger.outbox
    participant R as shell relay
    participant B as Sentin8:Bus
    H->>O: INSERT same-tx (idempotency = row id)
    Note over H,O: posting path: ? propagation - emit failure aborts
    O-->>R: NOTIFY ledger_outbox_changed
    R->>O: drain WHERE relayed = false AND attempts < 10
    R->>B: POST /v1/produce (M2M sentin8:bus:produce)
    alt 2xx
        R->>O: mark relayed
    else failure
        R->>O: attempts+1 (retry budget)
        Note over R,O: exhausted → stays for manual replay
    end
```

## 5. Cross-Cutting Concerns

- **Auth**: platform 8-step pipeline; step 5 is the only gate
  (embedded Shield, live-resolved roles, enforced scope-mirror set).
- **Service callers**: a bearer JWT always wins. When no Authorization
  header is present, the identity is the platform-workload certificate
  resolved from the TLS-injected `X-Sentin8-Client-Cert-*` headers
  (`auth::verify`). Every route a service caller reaches - postings,
  holds, availability, accounts, funding places, the internal schedule
  route, the func-host proxy-back and the statement-regeneration step -
  uses that fallback, not `verify_token` alone: the authorization switch,
  the credit engine and Sentin8:Cron present a certificate and no token,
  so a bearer-only check would answer 401 on the path the money path
  depends on. Sentin8:Cron's workload is granted the internal schedule
  scope (`bank8:ledger:schedules:write`) for the same reason.
- **A service caller is not a customer holder**: `auth::is_customer_holder`
  answers false for `token_tp = m2m` (M2M token or workload certificate),
  which is the rule the credit engine already applies. `!holder:view-all`
  alone would classify every workload certificate as a customer holder (the
  scope is M2M-only and no grant carries it), and a holder with no acting
  user id is answered not-found.
- **Tenant resolution**: token `env_id` claims; `X-Sentin8-Env-Id`
  honored for BFF-forwarded requests; unresolved context is rejected.
- **RLS context**: `set_tenant_context[_ext]` on the same
  connection/transaction as the data query; explicit `WHERE env_id = $N`
  clauses are defense-in-depth.
- **Idempotency**: posting `(env_id, idempotency_key)` partial unique
  index + ON CONFLICT; outbox row id is the produce idempotency key.
- **Audit**: domain writes to `audit_events` (posting path:
  fail-closed); canonical journal rows push to Sys via step 8c.
- **Rate limiting**: platform middleware stack (proxy-tier).
- **Graceful drain**: health shares the traffic counter gauge; Captain
  drains on upgrade-instance.
- **TLS**: in-process PQ-TLS via `sentin8-tls`; `X-Sentin8-*` context
  headers are the only tenant source.

## 6. Failure Modes & Recovery

```mermaid
flowchart TD
    P["POST /v1/postings"] -->|"audit or outbox insert fails"| AB["whole tx aborts<br/>500 - no half-posting"]
    P -->|"commit ok, relay down"| ROW["row unrelayed in ledger.outbox"]
    ROW -->|"NOTIFY / 5s poll"| RETRY["relay retry ≤10"]
    RETRY -->|"Bus returns"| OK["marked relayed"]
    RETRY -->|"budget exhausted"| STUCK["stays unrelayed - manual replay"]
    S["schedule batch"] -->|"job fails"| JD["jobs + dlq"]
    JD -->|"/v1/dlq/{id}/republish"| RE["re-enqueue + republished event"]
    AS["async posting enqueue"] -->|"bus produce fails"| ERR["request fails - never pending-without-event"]
```

- **Crash mid-transaction**: atomic rollback; no partial posting.
- **JWKS/credential rotation**: standard platform verify path; the workload
  identity is cert-file-based (minted-or-loaded from Acme), survives restarts.
- **Pool saturation**: capped pool (≤3); requests queue, never cascade.

## 7. Concurrency & Performance Model

- Tasks: shell relays/pushers + `event_consumer` (sys-family SSE); no
  other background loops.
- Posting batches process instructions sequentially in one
  transaction; per-product module context is cached per request
  (HashMap) to avoid re-reading product parameters per instruction.
- Balance updates use UPSERT (`ON CONFLICT … DO UPDATE`) so concurrent
  postings on one account serialize on the row, not the table.
- Hot paths: account/balance reads (indexed on
  `(account_id, denomination, address, phase)`), schedule due-scan
  (indexed on due-at + status).

## 8. Invariants, Insecure-Defaults Rejected, Unsafe Rationale

- A posting batch is double-entry balanced per denomination or is
  rejected before any write.
- Terminal states (posting completed, instruction terminal, account
  closed) never regress - every transition is guarded.
- `idempotency_key` duplicates return the original result, never a
  second posting.
- Money columns are DECIMAL; no float arithmetic on money anywhere.
- No `unsafe` code in the service.
- Rejected defaults: silent `let _ =` on in-transaction writes
  (mandatory `?` propagation); header-based tenant override without
  token binding.
- **The bank has one calendar.** The business date is the day every posting is
  booked to and the day a close advances. A posting instruction and its
  transactions carry that day; a value date before it is refused. A hold's
  expiry and a caller's staleness window follow the bank's clock, so
  advancing the day moves the bank's calendar without touching the wall
  clock.
- **An arranged facility is credit, never cash.** The ledger stores and
  reports the credit engine's facility; `available = balance + facility -
  SUM(active holds)`. The funding-place and park reads count the balance
  less holds only, so a repayment can never be drawn against a credit line.
- **The customer holder link names the CUSTOMER, never the caller.**
  `sentin8_auth_user_id` is stamped only when the caller is recording
  themselves (the request email equals the token email,
  case-insensitively); a staff-created record keeps it NULL. Stamping it
  from any user token bound a walk-in customer to the operator who
  entered them: the customer was invisible to their own sign-in, the
  operator became the holder of a stranger's account, and - because the
  partial unique index admits one row per auth user per environment -
  every customer after the first was refused with a bare "customer
  already exists". A holder link that can be wrong is worse than absent:
  absent is visible, wrong is not.
- **Every stored record has a read-only operator inspection.** A table
  the service writes but never reads back cannot be investigated through
  the service, and a question about its rows can then be answered only
  by going around the service. Declared equity distributions and their
  lines are readable at `GET /v1/admin/equity-distributions`: the
  distributions with their lines, the total number of lines, and any
  line whose distribution no longer exists. The route changes nothing and
  reads the environment the request names.

## 9. Testing Strategy

```mermaid
graph TD
    U["Unit - pure logic<br/>modules validators (64 tests)<br/>check_double_entry, params,<br/>contracts, SDK roundtrips"] --> I["Integration - DB-backed<br/>policy suites (engine semantics,<br/>scope-mirror parity, enroll gate)<br/>handler tests vs scratch DB"]
    I --> E["E2E - platform e2e-ts<br/>UI + BFF proxy flows only<br/>(no direct DB access)"]
```

- **Unit**: the module library and posting math are pure-function
  tested; contracts round-trips pin the wire format.
- **Integration**: policy wiring suites + handler suites against a
  scratch database.
- **Deliberately not tested**: the platform's transport layers
  (TLS/bus/relay), Flutter app UIs.
- **Distribution arithmetic is property-tested**: a sweep asserts every declared
  amount distributes exactly across many unit weightings, because a stranded
  cent per period is invisible in a single-case test. Schema invariants (FORCE
  RLS and the two idempotency keys) are asserted against the live database
  rather than assumed, since a lost constraint fails silently.

## 10. Open Questions

- ~~Statement generation~~ - **implemented** (design §10): the scheduled
  step computes the period rows and writes the JSON document to
  Sentin8:Storage via the `ledger-storage` workload certificate
  (`sentin8:storage:env:write`), and regeneration is a per-account-period
  Flow workflow (`domain: ledger`, `logic_id: statement-regen`,
  `correlation_id = account_id:period`) whose steps proxy back into
  `POST /v1/internal/statements/regen` - per-account retry/DLQ, and Flow's
  pending-dedupe partial index makes regenerate-idempotency structural.
- ~~Parameter-hierarchy caching~~ - **implemented** (design §10): the
  `viewEffective` read API serves from a bounded TTL cache keyed
  `(env_id, account_id, parameter_id, effective_at)` (30 s, prune-on-insert
  eviction); the posting money path stays transactional by design.
- ~~`/v1/jobs:batchRepublish` colon-form~~ - **closed**: the colon-form is
  canonical (the vendor wire-compat custom-method form), and the semantic
  follow-up landed: the override now lands in a distinct `overridden`
  status (CHECK constraint + handler), preserving the audit intent.

---

**Architecture & Design:** bank8:ledger and its underlying concepts were designed by [Hamid Jahanzad](https://www.linkedin.com/in/hamidjahanzad/).
