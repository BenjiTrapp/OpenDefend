from typing import Optional, TypedDict


class Case(TypedDict):
    case_id: str
    sha256: str
    created_utc: str
    artifacts: dict
    production: Optional[dict]
    next_steps: list[str]
