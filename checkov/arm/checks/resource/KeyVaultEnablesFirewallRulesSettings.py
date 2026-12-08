from typing import Any

from checkov.arm.base_resource_value_check import BaseResourceValueCheck
from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.common.util.data_structures_utils import find_in_dict


class KeyVaultEnablesFirewallRulesSettings(BaseResourceValueCheck):
    def __init__(self):
        name = "Ensure that key vault allows firewall rules settings"
        id = "CKV_AZURE_109"
        supported_resources = ['Microsoft.KeyVault/vaults']
        categories = [CheckCategories.NETWORKING]
        super().__init__(name=name, id=id, categories=categories, supported_resources=supported_resources)

    def scan_resource_conf(self, conf: dict[str, Any]) -> CheckResult:
        if find_in_dict(conf, "properties/publicNetworkAccess") == "Disabled":
            return CheckResult.PASSED

        return super().scan_resource_conf(conf)

    def get_inspected_key(self):
        return "properties/networkAcls/defaultAction"

    def get_expected_value(self):
        return "Deny"


check = KeyVaultEnablesFirewallRulesSettings()
