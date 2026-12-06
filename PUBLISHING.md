# Publishing checklist

## Already pushed an earlier version of this toolkit?
Copy the files from this version over your existing local folder (replace when asked), then:
```bash
git add .
git commit -m "fix: cross-platform support, scanner self-test, friendlier alert dispatcher, 102 tests"
git push
```
Then skip to step 3 below. Otherwise start at step 1.

## First-time publish

1. Create an **empty** public repo named `Third-Secops-Defender-Toolkit` at https://github.com/new
   (leave README / .gitignore / license **unchecked**; they are already here).
2. In this folder:
```bash
git init -b main
git add 01-port-scanner && git commit -m "feat(01): port scanner with banner grabbing and consent gate"
git add 02-alert-dispatcher && git commit -m "feat(02): alert dispatcher (slack/discord/email/webhook) with dedupe and sanitising"
git add 03-docker-security-checker && git commit -m "feat(03): docker and compose security checker"
git add 04-prompt-injection-guard && git commit -m "feat(04): layered prompt-injection guard with honest evaluation"
git add 05-devsecops-pipeline requirements-dev.txt && git commit -m "feat(05): devsecops tooling - workflow audit and security gate"
git add . && git commit -m "ci: pinned security pipeline, codeql, dependabot, docs"
git remote add origin https://github.com/2005agyemangr-ai/Third-Secops-Defender-Toolkit.git
git push -u origin main
```
3. Open the **Actions** tab. *Security Pipeline* and *CodeQL* should finish green.
   If something is red, open the failed step and share its last ~30 lines.
4. Settings -> Advanced Security: enable **Secret protection** and **Push protection**.
5. Settings -> Branches: add a rule requiring the **Security gate** check.
6. About box: add a description and topics
   `security` `blue-team` `devsecops` `python` `docker-security` `llm-security` `prompt-injection` `soc`.
7. Pin the repo on your profile.
