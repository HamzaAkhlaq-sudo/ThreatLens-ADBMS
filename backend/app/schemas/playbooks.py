from typing import Annotated, Literal

from pydantic import BaseModel, Field, StringConstraints

RuleCode = Literal["BRUTE_FORCE", "MULTI_USERNAME", "SUSPICIOUS_IP"]
Tag = Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, min_length=2, max_length=30)]
Title = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=150)]


class PlaybookStep(BaseModel):
    title: Title
    details: str = Field(default="", max_length=500)


class PlaybookSave(BaseModel):
    title: Title
    description: str = Field(default="", max_length=1000)
    rule_codes: list[RuleCode] = Field(default_factory=list)     # which alerts it helps with
    tags: list[Tag] = Field(default_factory=list, max_length=10)
    steps: list[PlaybookStep] = Field(min_length=1, max_length=20)


class PlaybookApply(BaseModel):
    playbook_id: str


class StepUpdate(BaseModel):
    done: bool
