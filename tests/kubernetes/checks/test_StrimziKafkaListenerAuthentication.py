import unittest
from pathlib import Path

from checkov.kubernetes.checks.resource.k8s.StrimziKafkaListenerAuthentication import check
from checkov.kubernetes.runner import Runner
from checkov.runner_filter import RunnerFilter


class TestStrimziKafkaListenerAuthentication(unittest.TestCase):
    def test_summary(self):
        test_files_dir = Path(__file__).parent / "example_StrimziKafkaListenerAuthentication"

        report = Runner().run(root_folder=str(test_files_dir), runner_filter=RunnerFilter(checks=[check.id]))
        summary = report.get_summary()

        passing_resources = {
            "Kafka.default.pass-scram",
            "Kafka.default.pass-all-listeners",
        }
        failing_resources = {
            "Kafka.default.fail-internal",
            "Kafka.default.fail-tls-only",
            "Kafka.default.fail-one-of-two",
            "Kafka.default.fail-empty-authentication",
        }

        self.assertEqual(summary["passed"], len(passing_resources))
        self.assertEqual(summary["failed"], len(failing_resources))
        self.assertEqual(summary["skipped"], 0)
        self.assertEqual(summary["parsing_errors"], 0)

        self.assertEqual({c.resource for c in report.passed_checks}, passing_resources)
        self.assertEqual({c.resource for c in report.failed_checks}, failing_resources)


if __name__ == "__main__":
    unittest.main()
