from __future__ import annotations

from typing import Any

from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.kubernetes.checks.resource.base_spec_check import BaseK8Check


class StrimziKafkaListenerAuthentication(BaseK8Check):
    def __init__(self) -> None:
        name = "Ensure Strimzi Kafka listeners require client authentication"
        id = "CKV_K8S_AIK_1"
        supported_kind = ("Kafka",)
        categories = (CheckCategories.KUBERNETES,)
        super().__init__(name=name, id=id, categories=categories, supported_entities=supported_kind)

    def scan_spec_conf(self, conf: dict[str, Any]) -> CheckResult:
        if not str(conf.get("apiVersion")).startswith("kafka.strimzi.io/"):
            return CheckResult.UNKNOWN

        spec = conf.get("spec")
        kafka = spec.get("kafka") if isinstance(spec, dict) else None
        listeners = kafka.get("listeners") if isinstance(kafka, dict) else None
        if not listeners or not isinstance(listeners, list):
            return CheckResult.UNKNOWN

        for listener in listeners:
            if isinstance(listener, dict) and not listener.get("authentication"):
                return CheckResult.FAILED

        return CheckResult.PASSED


check = StrimziKafkaListenerAuthentication()
