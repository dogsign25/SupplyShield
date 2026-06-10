from pydantic import BaseModel


class DockerFinding(BaseModel):
    rule_id: str
    message: str
    severity: str
    file_path: str
    line_number: int

