from __future__ import annotations

from pydantic import BaseModel, Field


class SbomComponent(BaseModel):
    type: str = "library"
    name: str
    version: str
    ecosystem: str
    purl: str


class SbomMetadata(BaseModel):
    tool: str = "SupplyShield"
    component_count: int


class Sbom(BaseModel):
    bom_format: str = Field(default="CycloneDX", alias="bomFormat")
    spec_version: str = Field(default="1.6", alias="specVersion")
    metadata: SbomMetadata
    components: list[SbomComponent]

