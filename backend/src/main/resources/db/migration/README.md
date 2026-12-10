# Database migrations (Flyway)

This directory is Flyway's migration location (`classpath:db/migration`).

## Files
- **`V1__baseline.sql`** — the full baseline schema. It is also the file local dev
  bootstraps from (`spring.sql.init.schema-locations`), so there is a single schema
  source. It is idempotent (`DROP IF EXISTS` / `CREATE IF NOT EXISTS` / `ALTER …
  IF EXISTS`) so dev can re-run it every boot.

## How it runs
- **Dev:** Flyway is disabled (`spring.flyway.enabled=false`); `spring.sql.init`
  applies `V1` (+ `data.sql`) on every boot.
- **Prod (`application-prod`):** Flyway is enabled.
  - Fresh/empty DB → Flyway runs `V1` then any `V2+`.
  - Existing live DB (has tables, no `flyway_schema_history`) → `baseline-on-migrate`
    records a baseline at V1 **without running it** (non-destructive), then applies
    only migrations newer than the baseline.

## Adding a change
Do **not** rewrite `V1` for a live change — the live DB is already baselined past it.
Add a new migration `V2__<desc>.sql`, `V3__<desc>.sql`, … (and mirror the change
into `V1` so fresh installs stay complete). New files auto-apply on the next prod
deploy and on fresh installs. Use `CREATE/ALTER … IF [NOT] EXISTS` to stay
re-runnable.

The older `backend/src/main/resources/db/migrations/` (plural) file is a historical
hand-applied migration, already folded into `V1`; it is outside Flyway's path.
