- This is a public GitHub repository, so the git-included files should not contain any personal data - passwords, MAC
  addresses, etc.
- Add all API requests I provide to you to the `API_REFERENCE.md` document for future reference. Comment it as you need
  and anonymize the payload.
- After every change, consider updating docs, tests and examples. Ask before updating production inventory.

## Development

- Before committing run `./tests/check.sh` (offline, Docker only). Changes to `service/` or the roles also need
  `./tests/e2e.sh` (throwaway controller in Docker; `--ansible` adds the playbook tests).
- A new resource type in `omada_core`/omada-api: a `Resource` in `engine.RESOURCES` and its edited lists in
  `engine.COLLECTIONS` (single mappings: `engine.SINGLETONS` + a `SingletonApi` in `ops.SINGLETONS`, which
  generates the REST + MCP endpoints; see `service/README.md`, Development), an entry in `tests/e2e/resources.py`, REST + MCP
  endpoints, and response models in `service/src/omada_service/schemas.py`; `service/tests/test_guards.py` must keep
  passing. Declare its ordering (`requires`, `inline_deletes`) and the references of its collections (`Ref`), and
  keep rollback working (the objects a failed apply touched are restored to git HEAD).
- `service/openapi.yaml` is generated: after an API change run `UPDATE_OPENAPI=1 pytest tests/test_service.py` in
  `service/`; the unit tests fail while it is stale.
- Passwords, PSKs and keys are write-only in the API: accepted on write, never returned (compare by hash).
- Tests against a real controller touch only the site `Test-Automation`.
- Update `README.md`, `service/README.md`, `tests/README.md` and `API_REFERENCE.md` along with the code.
