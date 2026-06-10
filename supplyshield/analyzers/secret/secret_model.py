from pydantic import BaseModel


class SecretFinding(BaseModel):
    type: str
    file_path: str
    line_number: int
    severity: str
    masked_value: str

