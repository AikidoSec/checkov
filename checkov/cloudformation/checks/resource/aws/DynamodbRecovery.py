from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.cloudformation.checks.resource.base_resource_value_check import BaseResourceValueCheck
from checkov.cloudformation.parser.cfn_keywords import ConditionFunctions


class DynamodbRecovery(BaseResourceValueCheck):
    def __init__(self):
        name = "Ensure Dynamodb point in time recovery (backup) is enabled"
        id = "CKV_AWS_28"
        supported_resources = ['AWS::DynamoDB::Table']
        categories = [CheckCategories.BACKUP_AND_RECOVERY]
        super().__init__(name=name, id=id, categories=categories, supported_resources=supported_resources)

    def get_inspected_key(self):
        return 'Properties/PointInTimeRecoverySpecification/PointInTimeRecoveryEnabled'

    @staticmethod
    def _all_false(value):
        if isinstance(value, dict) and ConditionFunctions.IF in value:
            branches = value[ConditionFunctions.IF]
            return isinstance(branches, list) and len(branches) == 3 and all(
                DynamodbRecovery._all_false(branch) for branch in branches[1:]
            )
        return value is False or (isinstance(value, str) and value.lower() == 'false')

    def scan_resource_conf(self, conf):
        properties = conf.get('Properties')
        recovery = properties.get('PointInTimeRecoverySpecification') if isinstance(properties, dict) else None
        enabled = recovery.get('PointInTimeRecoveryEnabled') if isinstance(recovery, dict) else None
        if isinstance(enabled, dict) and ConditionFunctions.IF in enabled:
            if self._all_false(enabled):
                return CheckResult.FAILED
            return CheckResult.PASSED
        return super().scan_resource_conf(conf)


check = DynamodbRecovery()
