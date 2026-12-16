import os
import unittest

from checkov.cloudformation.checks.resource.aws.DynamodbRecovery import check
from checkov.cloudformation.runner import Runner
from checkov.common.models.enums import CheckResult
from checkov.runner_filter import RunnerFilter


class TestDynamodbRecovery(unittest.TestCase):

    def _run_example(self, filename):
        current_dir = os.path.dirname(os.path.realpath(__file__))
        example = os.path.join(current_dir, 'example_DynamodbRecovery', filename)
        return Runner().run(root_folder=None, files=[example], runner_filter=RunnerFilter(checks=[check.id]))

    def test_conditional_recovery_passes(self):
        report = self._run_example('DynamodbRecovery-PASSED.yaml')
        self.assertIn('AWS::DynamoDB::Table.FooTable', [record.resource for record in report.passed_checks])

    def test_enabled_recovery_passes(self):
        conf = {'Properties': {'PointInTimeRecoverySpecification': {'PointInTimeRecoveryEnabled': True}}}
        self.assertEqual(check.scan_resource_conf(conf), CheckResult.PASSED)

    def test_disabled_recovery_fails(self):
        report = self._run_example('DynamodbRecovery-FAILED.yaml')
        self.assertCountEqual([record.resource for record in report.failed_checks], [
            'AWS::DynamoDB::Table.myDynamoDBTable', 'AWS::DynamoDB::Table.BazTable'
        ])

        conf = {'Properties': {'PointInTimeRecoverySpecification': {
            'PointInTimeRecoveryEnabled': {'Fn::If': ['Foo', 'false', 'False']}
        }}}
        self.assertEqual(check.scan_resource_conf(conf), CheckResult.FAILED)

    def test_summary(self):
        runner = Runner()
        current_dir = os.path.dirname(os.path.realpath(__file__))

        test_files_dir = current_dir + "/example_DynamodbRecovery"
        report = runner.run(root_folder=test_files_dir,runner_filter=RunnerFilter(checks=[check.id]))
        summary = report.get_summary()

        self.assertEqual(summary['passed'], 2)
        self.assertEqual(summary['failed'], 3)
        self.assertEqual(summary['skipped'], 0)
        self.assertEqual(summary['parsing_errors'], 0)


if __name__ == '__main__':
    unittest.main()
