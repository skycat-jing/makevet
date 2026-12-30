import unittest

from makevet.rules import RULE_IDS, RULE_SEVERITY, analyse_text, sort_findings


def rules_for(text):
    return [f.rule for f in analyse_text(text)]


class RuleCatalogueTests(unittest.TestCase):
    def test_at_least_ten_rules(self):
        self.assertGreaterEqual(len(RULE_IDS), 10)

    def test_every_rule_has_a_severity(self):
        for rule in RULE_IDS:
            self.assertIn(RULE_SEVERITY[rule], ("low", "medium", "high"))


class PipeToShellTests(unittest.TestCase):
    def test_curl_pipe_bash(self):
        self.assertIn("pipe-to-shell", rules_for("install:\n\tcurl -fsSL https://x.test/a.sh | bash\n"))

    def test_wget_pipe_sudo_sh(self):
        self.assertIn("pipe-to-shell", rules_for("install:\n\twget -qO- https://x.test/a | sudo sh\n"))

    def test_curl_to_file_is_fine(self):
        self.assertNotIn("pipe-to-shell", rules_for("install:\n\tcurl -fsSL https://x.test/a -o a\n"))


class SecretLiteralTests(unittest.TestCase):
    def test_assignment_with_literal(self):
        self.assertIn("secret-literal", rules_for("API_TOKEN = abc123def456\n"))

    def test_assignment_from_environment_is_fine(self):
        self.assertNotIn("secret-literal", rules_for("API_TOKEN = $(API_TOKEN)\n"))

    def test_empty_value_is_fine(self):
        self.assertNotIn("secret-literal", rules_for("API_TOKEN =\n"))

    def test_recipe_assignment(self):
        self.assertIn("secret-literal", rules_for("login:\n\tcurl -d PASSWORD=hunter2hunter2 https://x.test\n"))

    def test_non_secret_name_is_fine(self):
        self.assertNotIn("secret-literal", rules_for("APP_NAME = demo\n"))

    def test_recipe_secret_is_not_echoed(self):
        findings = analyse_text("login:\n\tcurl -d PASSWORD=hunter2hunter2 https://x.test\n")
        finding = [f for f in findings if f.rule == "secret-literal"][0]
        self.assertNotIn("hunter2hunter2", finding.context)


class CredentialUrlTests(unittest.TestCase):
    def test_password_in_url_assignment(self):
        self.assertIn("credential-in-url", rules_for("REPO = https://user:pass@git.test/repo.git\n"))

    def test_password_in_recipe(self):
        self.assertIn("credential-in-url", rules_for("clone:\n\tgit clone https://user:pass@git.test/repo.git\n"))

    def test_plain_url_is_fine(self):
        self.assertNotIn("credential-in-url", rules_for("REPO = https://git.test/repo.git\n"))

    def test_context_masks_the_password(self):
        findings = analyse_text("REPO = https://user:pass@git.test/repo.git\n")
        finding = [f for f in findings if f.rule == "credential-in-url"][0]
        self.assertNotIn("user:pass", finding.context)


class DangerousRmTests(unittest.TestCase):
    def test_rm_rf_root(self):
        self.assertIn("dangerous-rm", rules_for("clean:\n\trm -rf /\n"))

    def test_rm_rf_home(self):
        self.assertIn("dangerous-rm", rules_for("clean:\n\trm -rf ~/\n"))

    def test_rm_rf_var_is_fine(self):
        self.assertNotIn("dangerous-rm", rules_for("clean:\n\trm -rf $(BUILD_DIR)/\n"))

    def test_rm_rf_subdirectory_is_fine(self):
        self.assertNotIn("dangerous-rm", rules_for("clean:\n\trm -rf build/\n"))


class ForcePushTests(unittest.TestCase):
    def test_force_flag(self):
        self.assertIn("force-push", rules_for("push:\n\tgit push --force origin main\n"))

    def test_short_flag(self):
        self.assertIn("force-push", rules_for("push:\n\tgit push -f origin main\n"))

    def test_force_with_lease_is_fine(self):
        self.assertNotIn("force-push", rules_for("push:\n\tgit push --force-with-lease origin main\n"))

    def test_plain_push_is_fine(self):
        self.assertNotIn("force-push", rules_for("push:\n\tgit push origin main\n"))


class ChmodTests(unittest.TestCase):
    def test_chmod_777(self):
        self.assertIn("chmod-world-writable", rules_for("deploy:\n\tchmod 777 app.sh\n"))

    def test_recursive_0777(self):
        self.assertIn("chmod-world-writable", rules_for("deploy:\n\tchmod -R 0777 dist\n"))

    def test_symbolic_o_plus_w(self):
        self.assertIn("chmod-world-writable", rules_for("deploy:\n\tchmod o+w app.sh\n"))

    def test_chmod_755_is_fine(self):
        self.assertNotIn("chmod-world-writable", rules_for("deploy:\n\tchmod 755 app.sh\n"))


class TlsTests(unittest.TestCase):
    def test_curl_insecure(self):
        self.assertIn("tls-verification-off", rules_for("get:\n\tcurl -k https://x.test/a\n"))

    def test_curl_long_flag(self):
        self.assertIn("tls-verification-off", rules_for("get:\n\tcurl --insecure https://x.test/a\n"))

    def test_wget_no_check(self):
        self.assertIn("tls-verification-off", rules_for("get:\n\twget --no-check-certificate https://x.test/a\n"))

    def test_git_ssl_verify_false(self):
        self.assertIn("tls-verification-off", rules_for("get:\n\tgit -c http.sslVerify=false clone https://x.test/r.git\n"))

    def test_curl_without_k_is_fine(self):
        self.assertNotIn("tls-verification-off", rules_for("get:\n\tcurl -fsSL https://x.test/a\n"))


class HttpUrlTests(unittest.TestCase):
    def test_http_download(self):
        self.assertIn("http-url", rules_for("get:\n\tcurl -fsSL http://x.test/a\n"))

    def test_http_localhost_is_fine(self):
        self.assertNotIn("http-url", rules_for("get:\n\tcurl http://localhost:8080/health\n"))

    def test_https_is_fine(self):
        self.assertNotIn("http-url", rules_for("get:\n\tcurl https://x.test/a\n"))

    def test_http_in_assignment(self):
        self.assertIn("http-url", rules_for("BASE_URL = http://x.test/api\n"))


class SudoTests(unittest.TestCase):
    def test_sudo_in_recipe(self):
        self.assertIn("sudo-usage", rules_for("setup:\n\tsudo apt-get install jq\n"))

    def test_sudo_variable_is_fine(self):
        self.assertNotIn("sudo-usage", rules_for("setup:\n\t$(SUDO) apt-get install jq\n"))


class DockerTests(unittest.TestCase):
    def test_privileged_run(self):
        self.assertIn("docker-privileged", rules_for("run:\n\tdocker run --privileged app\n"))

    def test_normal_run_is_fine(self):
        self.assertNotIn("docker-privileged", rules_for("run:\n\tdocker run --rm -p 8080:80 app\n"))


class MissingSeparatorTests(unittest.TestCase):
    def test_spaces_before_command(self):
        self.assertIn("missing-separator", rules_for("build:\n    echo hi\n"))

    def test_tab_is_fine(self):
        self.assertNotIn("missing-separator", rules_for("build:\n\techo hi\n"))


class PhonyTests(unittest.TestCase):
    def test_clean_without_phony(self):
        self.assertIn("missing-phony", rules_for("clean:\n\trm -rf build\n"))

    def test_clean_in_phony_is_fine(self):
        self.assertNotIn("missing-phony", rules_for(".PHONY: clean\nclean:\n\trm -rf build\n"))

    def test_clean_with_prerequisite_is_fine(self):
        self.assertNotIn("missing-phony", rules_for("clean: build\n\trm -rf build\n"))


class RecursiveMakeTests(unittest.TestCase):
    def test_plain_make_call(self):
        self.assertIn("recursive-make", rules_for("all:\n\tmake test\n"))

    def test_make_variable_is_fine(self):
        self.assertNotIn("recursive-make", rules_for("all:\n\t$(MAKE) -C sub test\n"))

    def test_cmake_is_fine(self):
        self.assertNotIn("recursive-make", rules_for("all:\n\tcmake -S . -B build\n"))


class IgnoreErrorsTests(unittest.TestCase):
    def test_leading_dash_on_rm(self):
        self.assertIn("ignore-errors", rules_for("clean:\n\t-rm -rf build\n"))

    def test_leading_dash_on_echo_is_fine(self):
        self.assertNotIn("ignore-errors", rules_for("all:\n\t-echo done\n"))


class SortingTests(unittest.TestCase):
    def test_high_severity_comes_first(self):
        findings = analyse_text("clean:\n\trm -rf /\n\techo hi\n")
        ordered = sort_findings(findings)
        self.assertEqual(ordered[0].severity, "high")

    def test_clean_makefile_has_no_findings(self):
        text = ".PHONY: all\nall:\n\techo hi\n"
        self.assertEqual(analyse_text(text), [])


if __name__ == "__main__":
    unittest.main()
