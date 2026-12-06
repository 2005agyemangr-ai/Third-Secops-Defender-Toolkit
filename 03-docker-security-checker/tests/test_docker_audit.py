import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import docker_audit as da

S = os.path.join(os.path.dirname(__file__), "..", "samples")


def rules(findings):
    return {f["rule"] for f in findings}


def df(body):
    return da.audit_dockerfile(body)


GOOD_DF = """FROM python:3.12-slim
USER app
HEALTHCHECK CMD true
CMD ["python"]
"""


class DockerfileTests(unittest.TestCase):
    def test_hardened_samples_are_clean(self):
        for name in ("Dockerfile.hardened", "docker-compose.hardened.yml"):
            self.assertEqual(da.audit_file(os.path.join(S, name)), [], name)

    def test_insecure_dockerfile_hits_all_rules(self):
        found = rules(da.audit_file(os.path.join(S, "Dockerfile.insecure")))
        self.assertEqual(found, {f"DK-00{i}" for i in (1, 2, 3, 4, 5, 6, 7, 8, 9)})

    def test_minimal_good_dockerfile_clean(self):
        self.assertEqual(df(GOOD_DF), [])

    def test_untagged_and_latest_base(self):
        self.assertIn("DK-001", rules(df(GOOD_DF.replace("python:3.12-slim", "python"))))
        self.assertIn("DK-001", rules(df(GOOD_DF.replace("3.12-slim", "latest"))))

    def test_digest_pinned_scratch_and_stage_refs_ok(self):
        self.assertNotIn("DK-001", rules(df(GOOD_DF.replace("python:3.12-slim", "python@sha256:" + "a" * 64))))
        multi = "FROM golang:1.22 AS build\nRUN true\nFROM scratch\nCOPY --from=build /x /x\nUSER 1000\nHEALTHCHECK CMD true\n"
        self.assertEqual(df(multi), [])
        staged = "FROM golang:1.22 AS build\nFROM build\nUSER 1000\nHEALTHCHECK CMD true\n"
        self.assertNotIn("DK-001", rules(df(staged)))

    def test_root_user_detection(self):
        self.assertIn("DK-002", rules(df(GOOD_DF.replace("USER app", "USER root"))))
        self.assertIn("DK-002", rules(df(GOOD_DF.replace("USER app\n", ""))))
        self.assertIn("DK-002", rules(df(GOOD_DF.replace("USER app", "USER 0:0"))))

    def test_only_final_stage_user_matters(self):
        text = "FROM golang:1.22 AS build\nUSER root\nFROM alpine:3.20\nUSER nobody\nHEALTHCHECK CMD true\n"
        self.assertNotIn("DK-002", rules(df(text)))

    def test_line_continuations_joined(self):
        text = GOOD_DF + "RUN apt-get update && \\\n    apt-get install -y curl\n"
        self.assertIn("DK-006", rules(df(text)))

    def test_secret_env_forms(self):
        self.assertIn("DK-005", rules(df(GOOD_DF + "ENV API_KEY=abc123\n")))
        self.assertIn("DK-005", rules(df(GOOD_DF + "ENV API_KEY abc123\n")))
        self.assertNotIn("DK-005", rules(df(GOOD_DF + "ENV APP_NAME=demo\n")))
        self.assertNotIn("DK-005", rules(df(GOOD_DF + "ENV TOKEN=$FROM_ELSEWHERE\n")))
        self.assertIn("DK-005", rules(df(GOOD_DF + "ARG TOKEN=$FROM_ELSEWHERE\n")))  # ARGs stay visible in image history

    def test_add_variants(self):
        self.assertNotIn("DK-003", rules(df(GOOD_DF + "ADD app.tar.gz /opt/\n")))
        self.assertIn("DK-003", rules(df(GOOD_DF + "ADD https://x.example/a.sh /a.sh\n")))

    def test_ignore_comment(self):
        text = GOOD_DF.replace("HEALTHCHECK CMD true\n", "") + "RUN chmod 777 /tmp/x  # audit:ignore DK-009\n"
        self.assertNotIn("DK-009", rules(df(text)))
        self.assertIn("DK-007", rules(df(text)))


class ComposeTests(unittest.TestCase):
    def test_insecure_compose_hits_all_rules(self):
        found = rules(da.audit_file(os.path.join(S, "docker-compose.insecure.yml")))
        self.assertEqual(found, {f"CP-00{i}" for i in range(1, 10)})

    def test_service_attribution(self):
        f = da.audit_compose("services:\n  a:\n    image: x:1\n    security_opt:\n      - no-new-privileges:true\n  b:\n    image: y:1\n    privileged: true\n    security_opt:\n      - no-new-privileges:true\n")
        self.assertEqual([(x["rule"], "'b'" in x["message"]) for x in f], [("CP-001", True)])

    def test_localhost_bound_db_port_ok_public_not(self):
        base = "services:\n  db:\n    image: postgres:16\n    security_opt:\n      - no-new-privileges:true\n    ports:\n      - \"{}\"\n"
        self.assertNotIn("CP-009", rules(da.audit_compose(base.format("127.0.0.1:5432:5432"))))
        self.assertIn("CP-009", rules(da.audit_compose(base.format("5432:5432"))))
        self.assertNotIn("CP-009", rules(da.audit_compose(base.format("8080:80"))))

    def test_env_secrets_literal_vs_reference(self):
        base = "services:\n  s:\n    image: x:1\n    security_opt:\n      - no-new-privileges:true\n    environment:\n      - {}\n"
        self.assertIn("CP-006", rules(da.audit_compose(base.format("DB_PASSWORD=hunter2"))))
        self.assertNotIn("CP-006", rules(da.audit_compose(base.format("DB_PASSWORD=${DB_PASSWORD}"))))
        self.assertNotIn("CP-006", rules(da.audit_compose(base.format("DB_PASSWORD_FILE=/run/secrets/x"))))


class CLITests(unittest.TestCase):
    def test_exit_codes_and_directory_scan(self):
        self.assertEqual(da.main([os.path.join(S, "Dockerfile.hardened")]), 0)
        self.assertEqual(da.main([S]), 1)

    def test_min_severity_threshold(self):
        low_only = os.path.join(S, "Dockerfile.hardened")
        self.assertEqual(da.main([low_only, "--min-severity", "high"]), 0)
        self.assertEqual(da.main([os.path.join(S, "Dockerfile.insecure"), "--min-severity", "high"]), 1)

    def test_non_docker_files_ignored(self):
        self.assertEqual(da.audit_file(os.path.join(os.path.dirname(__file__), "test_docker_audit.py")), [])


if __name__ == "__main__":
    unittest.main()
