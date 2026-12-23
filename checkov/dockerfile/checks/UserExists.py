from __future__ import annotations

from typing import TYPE_CHECKING

from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.dockerfile.base_dockerfile_check import BaseDockerfileCheck
from checkov.dockerfile.utils import is_nonroot_base_image

if TYPE_CHECKING:
    from dockerfile_parse.parser import _Instruction


class UserExists(BaseDockerfileCheck):
    def __init__(self) -> None:
        name = "Ensure that a user for the container has been created"
        id = "CKV_DOCKER_3"
        supported_instructions = ("*",)
        categories = (CheckCategories.IAM,)
        super().__init__(name=name, id=id, categories=categories, supported_instructions=supported_instructions)

    def scan_resource_conf(self, conf: dict[str, list[_Instruction]]) -> tuple[CheckResult, list[_Instruction] | None]:  # type:ignore[override]  # special wildcard behaviour
        for instruction, content in conf.items():
            if instruction == "USER":
                return CheckResult.PASSED, content

        # a USER instruction is not needed, if the image of the final build stage runs as a
        # non-root user by default, e.g. a distroless nonroot variant
        from_instructions = conf.get("FROM")
        if from_instructions and is_nonroot_base_image(from_instructions[-1]["value"]):
            return CheckResult.PASSED, [from_instructions[-1]]

        return CheckResult.FAILED, None


check = UserExists()
