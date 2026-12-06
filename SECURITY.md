# Security Policy

## Supported versions
Only the latest commit on `main` is maintained.

## Reporting a vulnerability
Please **do not** open a public issue for security problems. Use GitHub's private
reporting instead: *Security tab → Report a vulnerability*. You can expect an
acknowledgement within a few days.

## Scope note
Everything under `05-devsecops-pipeline/examples/` and the `*insecure*` files in `03-docker-security-checker/samples/`
is intentionally insecure demo material used to show what the tools detect. Test corpora (e.g. `04-prompt-injection-guard/eval/`)
contain attack strings on purpose. None of this is a vulnerability.
