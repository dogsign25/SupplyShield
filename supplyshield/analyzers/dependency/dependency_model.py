from pydantic import BaseModel


class Dependency(BaseModel):
    name: str
    version: str
    ecosystem: str
    source_file: str

