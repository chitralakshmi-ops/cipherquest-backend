from typing import Literal
from pydantic import BaseModel

Severity = Literal["High", "Medium", "Low"]


class Finding(BaseModel):
    module: str
    severity: Severity
    title: str
    body: str
    why_it_matters: str


class ModuleResult(BaseModel):
    module: str
    findings: list[Finding] = []
    data: dict[str, str] = {}
    available: bool = True


class InvestigationRequest(BaseModel):
    url: str
